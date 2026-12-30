package root

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Backups: made, looked into, restored; a restore that fails is taken back.
//
// A backup is one .tar.gz: manifest.json, and files under fixed names that each have their place on this server. It is
// only read into memory and written by the code here, so nothing in it decides where something goes.
//
//	wireguard/PATH          Helper.WG: <iface>.conf, keys, profiles, clients.txt
//	home-configs/NAME.conf  the copies of the profiles
//	links/N.key             the keys of the links to exit nodes
//	state/*.json            stateArcs
//	settings/server.conf

var backupCommands = map[string]command{
	"backup-create":  {run: (*Call).cmdBackupCreate, changes: true}, // no change halfway through it
	"backup-stage":   {run: (*Call).cmdBackupStage, changes: true},
	"backup-preview": {run: (*Call).cmdBackupPreview},
	"backup-restore": {run: (*Call).cmdBackupRestore, changes: true},
}

const (
	backupFormat  = "opsdesk-vpn-backup"
	backupVersion = 2
	maxUpload     = 32 << 20 // compressed
	maxUnpacked   = 128 << 20
	maxFile       = 8 << 20
	maxHistory    = 48 << 20 // the traffic history of old versions
	maxMembers    = 4096

	serverArc = "settings/server.conf"
	adminArc  = "state/admin.json"
	peopleArc = "state/people.json"
	historyDB = "state/flow-history.db"
)

var (
	stateArcs = []string{"state/network.json", "state/clients.json", peopleArc, adminArc}
	// From older versions: accepted, never restored.
	retiredArcs = []string{historyDB, "state/online.json", "online/sites.json", "settings/opsdesk-vpn"}
	areas       = []string{"wireguard", "home-configs", "state", "settings", "links", "online"}

	arcRe      = regexp.MustCompile(`^[A-Za-z0-9@_.+=,~-]{1,128}(/[A-Za-z0-9@_.+=,~-]{1,128}){0,5}$`)
	linkArcRe  = regexp.MustCompile(`^links/([1-9][0-9]?)\.key$`)
	linkKeyRe  = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=(\n[A-Za-z0-9+/]{43}=)?\n?$`)
	backupIDRe = regexp.MustCompile(`^(upload|pre-restore)-\d{8}-\d{6}-[0-9a-f]{8}$`)
	labelRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]{0,62}$`)
	badKinds   = map[byte]string{
		tar.TypeSymlink: "symlink", tar.TypeLink: "hard link", tar.TypeFifo: "FIFO",
		tar.TypeChar: "device file", tar.TypeBlock: "device file",
	}
)

type savedFile struct {
	data []byte
	mode fs.FileMode
}

type manifest struct {
	Format     string       `json:"format"`
	Version    int          `json:"format_version"`
	App        string       `json:"app_version"`
	Server     string       `json:"server"`
	Created    int64        `json:"created"`
	CreatedUTC string       `json:"created_utc"`
	Clients    int          `json:"clients"`
	Files      []listedFile `json:"files"`
}

type listedFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
	Mode   string `json:"mode"`
}

type archive struct {
	manifest
	files  map[string]savedFile
	server map[string]string // its server.conf
	raw    []byte
	path   string   // where it is stored, or ""
	left   []string // what harmless took out
}

func sum(data []byte) string { s := sha256.Sum256(data); return hex.EncodeToString(s[:]) }

func area(arc string) string { name, _, _ := strings.Cut(arc, "/"); return name }

func names(files map[string]savedFile) []string { return slices.Sorted(maps.Keys(files)) }

// place is where a file of a backup goes on this server, or "": nowhere.
func (c *Call) place(arc, home string) string {
	in, rel, _ := strings.Cut(arc, "/")
	switch {
	case in == "wireguard":
		return filepath.Join(c.WG, rel)
	case in == "home-configs" && home != "":
		return filepath.Join(home, rel)
	case in == "links":
		return filepath.Join(c.Etc, "links", rel)
	case arc == serverArc:
		return c.serverConf()
	case slices.Contains(stateArcs, arc):
		return filepath.Join(c.State, rel)
	}
	return ""
}

func checkArc(name string) error {
	if !arcRe.MatchString(name) || !fs.ValidPath(name) {
		return die("%s: unexpected file name", name)
	}
	link, parts := linkArcRe.FindStringSubmatch(name), strings.Count(name, "/")
	if parts > 0 && area(name) == "wireguard" || link != nil && atoi(link[1]) <= linkMax ||
		parts == 1 && area(name) == "home-configs" && strings.HasSuffix(name, ".conf") ||
		name == serverArc || slices.Contains(stateArcs, name) || slices.Contains(retiredArcs, name) {
		return nil
	}
	return die("%s: not part of a backup", name)
}

// rightContent: a link's file holds its keys and nothing else.
func rightContent(arc string, data []byte) bool { return area(arc) != "links" || linkKeyRe.Match(data) }

// ---- an archive, which can come from anybody

func readArchive(data []byte, path string) (*archive, error) {
	a := &archive{files: map[string]savedFile{}, raw: data, path: path}
	if err := a.read(); err != nil {
		return nil, die("backup rejected: %v", err)
	}
	return a, nil
}

func (a *archive) read() error {
	if len(a.raw) > maxUpload {
		return die("archive is larger than %d MiB", maxUpload>>20)
	}
	if !bytes.HasPrefix(a.raw, []byte("\x1f\x8b")) {
		return die("not a .tar.gz archive")
	}
	damaged := func(err error) error { return die("archive is damaged or not a tar.gz: %v", err) }
	unzipped, err := gzip.NewReader(bytes.NewReader(a.raw))
	if err != nil {
		return damaged(err)
	}
	var dirs []string
	left := int64(maxUnpacked)
	tr := tar.NewReader(io.LimitReader(unzipped, 2*maxUnpacked)) // headers cost something too
	for count := 1; ; count++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return damaged(err)
		}
		if h.Typeflag == tar.TypeDir {
			h.Name = strings.TrimRight(h.Name, "/")
		}
		most := int64(maxFile)
		if h.Name == historyDB {
			most = maxHistory
		}
		_, twice := a.files[h.Name]
		switch {
		case count > maxMembers:
			return die("too many files in the archive (over %d)", maxMembers)
		case strings.HasPrefix(h.Name, "/"):
			return die("%s: absolute path", h.Name)
		case slices.Contains(strings.Split(h.Name, "/"), ".."):
			return die("%s: path goes outside the backup (..)", h.Name)
		case h.Typeflag == tar.TypeDir:
			dirs = append(dirs, h.Name)
			continue
		case h.Typeflag != tar.TypeReg:
			return die("%s: %s not allowed", h.Name, cmp.Or(badKinds[h.Typeflag], "special file"))
		case h.Size > most:
			return die("%s: file larger than %d MiB", h.Name, most>>20)
		case h.Size > left:
			return die("archive unpacks to more than %d MiB", maxUnpacked>>20)
		case twice:
			return die("%s: appears twice", h.Name)
		}
		left -= h.Size
		content, err := io.ReadAll(tr)
		if err != nil {
			return damaged(err)
		}
		a.files[h.Name] = savedFile{content, fs.FileMode(h.Mode) & 0o777} //nolint:gosec // nine bits of it
	}
	list, ok := a.files["manifest.json"]
	if !ok {
		return die("not an OpsDesk VPN backup (no manifest.json)")
	}
	delete(a.files, "manifest.json")
	for _, d := range dirs {
		if !slices.Contains(areas, d) && (area(d) != "wireguard" || !arcRe.MatchString(d) || !fs.ValidPath(d)) {
			return die("%s: not part of a backup", d)
		}
	}
	for _, arc := range names(a.files) {
		if err := checkArc(arc); err != nil {
			return err
		}
		if !rightContent(arc, a.files[arc].data) {
			return die("%s: the content is not what this file holds", arc)
		}
	}
	if err := a.readManifest(list.data); err != nil {
		return err
	}
	if a.server = parseKV(string(a.files[serverArc].data)); len(a.server) == 0 {
		return die("no server settings (settings/server.conf) in the backup")
	}
	iface := cmp.Or(a.server["INTERFACE"], "wg0")
	if !ifaceRe.MatchString(iface) {
		return die("bad INTERFACE in the backup's server settings")
	}
	if _, ok := a.files["wireguard/"+iface+".conf"]; !ok {
		return die("no WireGuard config (%s.conf) in the backup", iface)
	}
	for _, arc := range names(a.files) {
		if name, ok := strings.CutPrefix(arc, "wireguard/"); ok && !strings.Contains(name, "/") && strings.HasSuffix(name, ".conf") {
			a.harmless(arc, strings.TrimSuffix(name, ".conf"))
		}
	}
	return nil
}

// What wg-quick may read in the server's own file. Everything else in it can run a command, as root.
var plainKeys = []string{"privatekey", "address", "listenport", "mtu", "publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"}

// harmless takes out of a WireGuard file what is neither a plain setting nor a rule of our own.
func (a *archive) harmless(arc, iface string) {
	f, ours := a.files[arc], handmadeIn(iface)
	var keep strings.Builder
	for line := range strings.Lines(string(f.data)) {
		text, _, _ := strings.Cut(line, "#") // as wg-quick reads it
		key, _, set := strings.Cut(text, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		section := strings.HasPrefix(key, "[")
		if key != "" && !section && !(set && slices.Contains(plainKeys, key)) && !ours.MatchString(line) {
			a.left = append(a.left, strings.TrimSpace(text))
			continue
		}
		keep.WriteString(line)
	}
	f.data = []byte(keep.String())
	a.files[arc] = f
}

// readManifest checks that the archive holds exactly the files it says, unchanged.
func (a *archive) readManifest(data []byte) error {
	var wrong *json.UnmarshalTypeError // that field is empty then
	if err := json.Unmarshal(data, &a.manifest); err != nil && !errors.As(err, &wrong) || !utf8.Valid(data) {
		return die("manifest.json is not valid JSON")
	}
	field := ""
	if wrong != nil {
		field = wrong.Field
	}
	switch {
	case a.Format != backupFormat:
		return die("not an OpsDesk VPN backup (manifest format)")
	case a.Version < 1:
		return die("manifest has no valid format_version")
	case a.Version > backupVersion:
		return die("backup format %d is newer than this app understands (%d)", a.Version, backupVersion)
	case a.Files == nil || strings.TrimRight(field, "0123456789") == "files.":
		return die("manifest has no file list")
	}
	seen := map[string]bool{}
	for _, f := range a.Files {
		is, ok := a.files[f.Path]
		switch {
		case f.Path == "" || seen[f.Path]:
			return die("manifest lists a file twice or without a path")
		case !ok:
			return die("%s: in the manifest but missing from the archive", f.Path)
		case f.Size != len(is.data):
			return die("%s: size does not match the manifest", f.Path)
		case f.SHA256 != sum(is.data):
			return die("%s: checksum does not match the manifest", f.Path)
		}
		seen[f.Path] = true
	}
	for _, arc := range names(a.files) {
		if !seen[arc] {
			return die("%s: in the archive but not in the manifest", arc)
		}
	}
	switch field {
	case "server", "app_version":
		return die("manifest %s is not text", field)
	case "created":
		return die("manifest created time is not a number")
	}
	return nil
}

// keeps: restoring this backup leaves a file alone that it does not have. The admin's account, the people and the links' keys
// were not always saved, and a part that is missing whole was not saved at all.
func (a *archive) keeps(arc string) bool {
	return arc == adminArc || arc == peopleArc || area(arc) == "links" ||
		!slices.ContainsFunc(names(a.files), func(n string) bool { return area(n) == area(arc) })
}

// ---- what is on this server

// readPlain reads an ordinary file. A link is no file at all: whose home it is, and the web interface among its own
// files, could make one to what only root may read.
func readPlain(path string, most int64) (f savedFile, ok bool, err error) {
	file, err := openPlain(path)
	if err != nil {
		return f, false, nil //nolint:nilerr // there is none
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return f, false, err
	}
	data, err := io.ReadAll(io.LimitReader(file, most+1))
	return savedFile{data, st.Mode().Perm()}, true, err
}

// collect is what a backup of this server holds now.
func (c *Call) collect(home string) (map[string]savedFile, error) {
	files := map[string]savedFile{}
	take := func(arc, path string) error {
		f, ok, err := readPlain(path, maxFile)
		switch {
		case err != nil || !ok:
			return err
		case len(f.data) > maxFile:
			return die("%s is larger than %d MiB", path, maxFile>>20)
		case !rightContent(arc, f.data): // it would make the whole backup impossible to restore
			log.Printf("backup: %s is damaged and was left out", arc)
			return nil
		}
		files[arc] = f
		return nil
	}
	for _, in := range []string{"wireguard", "home-configs", "links"} {
		top := c.place(in, home)
		err := filepath.WalkDir(top, func(path string, d fs.DirEntry, err error) error {
			rel, _ := filepath.Rel(top, path)
			arc := in + "/" + filepath.ToSlash(rel)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				return nil
			case err != nil:
				return err
			case d.IsDir() && in != "wireguard" && path != top:
				return fs.SkipDir
			case d.IsDir() || checkArc(arc) != nil:
				return nil
			}
			return take(arc, path)
		})
		if err != nil {
			return nil, err
		}
	}
	for _, arc := range append([]string{serverArc}, stateArcs...) {
		if err := take(arc, c.place(arc, home)); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// portable is the same with the admin's two-factor secrets opened: another server has another key. One that does not
// open is left out, so that two-factor is off after a restore and nobody is locked out.
func (c *Call) portable(files map[string]savedFile) map[string]savedFile {
	admin, fields := files[adminArc], map[string]json.RawMessage{}
	if !bytes.Contains(admin.data, []byte(`"enc:`)) || json.Unmarshal(admin.data, &fields) != nil {
		return files
	}
	for _, key := range []string{"totp", "totp_pending"} {
		part := map[string]any{}
		if json.Unmarshal(fields[key], &part) != nil || part == nil {
			continue
		}
		sealed, _ := part["secret"].(string)
		secret, err := c.unseal(sealed, "admin.totp")
		if err != nil {
			delete(fields, key)
			continue
		}
		part["secret"] = secret
		fields[key], _ = json.Marshal(part)
	}
	admin.data, _ = json.Marshal(fields)
	files = maps.Clone(files)
	files[adminArc] = admin
	return files
}

func clientNames(files map[string]savedFile) []string {
	out := []string{}
	for line := range strings.Lines(string(files["wireguard/configs/clients.txt"].data)) {
		if f := strings.Fields(line); len(f) >= 4 {
			out = append(out, f[0])
		}
	}
	return out
}

// pack makes a backup of what is here now. The labels say which server and version it is of.
func (c *Call) pack(home string, labels map[string]string) (now map[string]savedFile, packed []byte, err error) {
	if now, err = c.collect(home); err != nil {
		return nil, nil, err
	}
	files := c.portable(now)
	host, _ := os.Hostname()
	if !labelRe.MatchString(host) {
		host = "server"
	}
	at := time.Now()
	list := manifest{
		Format: backupFormat, Version: backupVersion, App: cmp.Or(labels["version"], "unknown"),
		Server: cmp.Or(labels["server"], host), Created: at.Unix(), CreatedUTC: at.UTC().Format("2006-01-02T15:04:05Z"),
		Clients: len(clientNames(files)), Files: []listedFile{},
	}
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	add := func(name string, data []byte, mode fs.FileMode) error {
		err := tw.WriteHeader(&tar.Header{
			Name: name, Size: int64(len(data)), Mode: int64(mode), ModTime: at, Uname: "root", Gname: "root",
		})
		if err == nil {
			_, err = tw.Write(data)
		}
		return err
	}
	for _, arc := range names(files) {
		f := files[arc]
		list.Files = append(list.Files, listedFile{arc, sum(f.data), len(f.data), fmt.Sprintf("%04o", f.mode)})
		if err := add(arc, f.data, f.mode); err != nil {
			return nil, nil, err
		}
	}
	text, err := json.MarshalIndent(list, "", " ")
	err = errors.Join(err, add("manifest.json", text, 0o600), tw.Close(), gz.Close())
	return now, out.Bytes(), err
}

// ---- the backups that are stored here

// backupPath is a file among them. Only root gets into its folder, while the web interface can write in the one around it.
func (h *Helper) backupPath(name string) (string, error) {
	dir := filepath.Join(h.State, "backups")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() || !ownedByUs(st) {
		return "", die("refusing %s: not a directory owned by root", dir)
	}
	return filepath.Join(dir, name), os.Chmod(dir, 0o700) //nolint:gosec // a folder
}

// store saves a backup and returns its id. An upload is kept for an hour, of those made before a change the last 5.
func (h *Helper) store(kind string, data []byte) (id string, err error) {
	random := make([]byte, 4)
	_, _ = rand.Read(random)
	id = fmt.Sprintf("%s-%s-%x", kind, time.Now().Format("20060102-150405"), random)
	path, err := h.backupPath(id + ".tar.gz")
	if err == nil {
		err = writeNew(path, string(data), 0o600)
	}
	if err != nil {
		return "", err
	}
	all, _ := filepath.Glob(filepath.Join(filepath.Dir(path), kind+"-*.tar.gz")) // the oldest first: their names say when
	for i, path := range all {
		st, err := os.Lstat(path)
		late := err == nil && time.Since(st.ModTime()) > time.Hour
		if kind == "upload" && late || kind != "upload" && i < len(all)-5 {
			_ = os.Remove(path)
		}
	}
	return id, nil
}

func backupArgs(args []string) (map[string]string, error) {
	asked, err := arguments(args, "id", "server", "version")
	for k, v := range asked {
		if k == "id" && !backupIDRe.MatchString(v) {
			return nil, die("bad backup id")
		}
		if k != "id" && !labelRe.MatchString(v) {
			return nil, die("bad %s", k)
		}
	}
	return asked, err
}

// asked reads the backup that a command is about.
func (c *Call) asked(args []string) (*archive, map[string]string, error) {
	asked, err := backupArgs(args)
	if err != nil {
		return nil, nil, err
	}
	id := asked["id"]
	if id == "" {
		return nil, nil, die("bad backup id")
	}
	path, err := c.backupPath(id + ".tar.gz")
	if err != nil {
		return nil, nil, err
	}
	f, ok, err := readPlain(path, maxUpload)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return nil, nil, die("no such backup: %s", id)
	}
	a, err := readArchive(f.data, path)
	return a, asked, err
}

// ---- the commands

func (c *Call) cmdBackupCreate(args []string) error {
	asked, err := backupArgs(args)
	if err != nil {
		return err
	}
	_, data, err := c.pack(c.homeCopies(), asked)
	if err != nil {
		return die("backup failed: %v", err)
	}
	c.out.Write(data)
	return nil
}

// cmdBackupStage keeps an upload until the person has seen what it would change.
func (c *Call) cmdBackupStage([]string) error {
	data, err := io.ReadAll(io.LimitReader(c.in, maxUpload+1))
	if err != nil {
		return err
	}
	a, err := readArchive(data, "")
	if err != nil {
		return err
	}
	id, err := c.store("upload", data)
	if err != nil {
		return err
	}
	return c.preview(a, id)
}

func (c *Call) cmdBackupPreview(args []string) error {
	a, asked, err := c.asked(args)
	if err != nil {
		return err
	}
	return c.preview(a, asked["id"])
}

// preview says what is in a backup, without its secrets.
func (c *Call) preview(a *archive, id string) error {
	devices := clientNames(a.files)
	return c.answer(map[string]any{
		"id": id, "sha256": sum(a.raw), "size": len(a.raw), "files": len(a.files), "clients": len(devices), "client_names": devices,
		"server": a.Server, "app_version": a.App, "format_version": a.Version, "created": a.Created,
	})
}

// putFiles makes the files of this server those of a backup. All are written next to their places first: a disk that
// is full is noticed before anything has changed. What the backup does not have goes, unless keeps says otherwise.
func (c *Call) putFiles(files map[string]savedFile, home string, keeps func(arc string) bool) error {
	now, err := c.collect(home)
	if err != nil {
		return err
	}
	ready := map[string]string{}
	defer func() {
		for tmp := range ready {
			_ = os.Remove(tmp) // there is none when all went well
		}
	}()
	for arc, f := range files {
		path := c.place(arc, home)
		if path == "" {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		tmp, err := stage(path, string(f.data), func(tmp string) error { return handOver(tmp, arc, home, f.mode) })
		if err != nil {
			return err
		}
		ready[tmp] = path
	}
	for tmp, path := range ready {
		if err := os.Rename(tmp, path); err != nil {
			return err
		}
	}
	for arc := range now {
		if _, ok := files[arc]; !ok && !keeps(arc) {
			if err := removeFile(c.place(arc, home)); err != nil {
				return err
			}
		}
	}
	return nil
}

// handOver gives a restored file its mode and its owner: root, but the web interface has files of its own, and a copy of
// a profile is for whose home it is in.
func handOver(tmp, arc, home string, mode fs.FileMode) error {
	var err error
	switch in := area(arc); {
	case arc == serverArc, arc == "state/network.json":
		mode = 0o644
	case in == "links":
		mode = 0o600
	case in == "state":
		mode = 0o600
		if uid, gid := webIDs(); uid > 0 {
			err = os.Chown(tmp, uid, gid)
		}
	case in == "home-configs":
		var folder fs.FileInfo
		if folder, err = os.Stat(home); err == nil {
			err = chownLike(tmp, folder)
		}
	}
	return errors.Join(err, os.Chmod(tmp, cmp.Or(mode, 0o600)))
}

// keepHome puts this server's own folder for copies of the profiles into the settings of the backup: no file may choose where root writes.
func (a *archive) keepHome(own string) {
	f, was := a.files[serverArc], a.server["PROFILE_HOME"]
	if own == was {
		return
	}
	var out strings.Builder
	for line := range strings.Lines(string(f.data)) {
		if key, _, _ := strings.Cut(line, "="); strings.TrimSpace(key) != "PROFILE_HOME" {
			out.WriteString(line)
		}
	}
	if own != "" {
		if text := out.String(); text != "" && !strings.HasSuffix(text, "\n") {
			out.WriteString("\n")
		}
		out.WriteString("PROFILE_HOME=" + own + "\n")
	}
	f.data = []byte(out.String())
	a.files[serverArc], a.server["PROFILE_HOME"] = f, own
}

// cmdBackupRestore first makes a backup of what is here now, which is also what is put back when anything fails.
func (c *Call) cmdBackupRestore(args []string) error {
	a, asked, err := c.asked(args)
	if err != nil {
		return err
	}
	home := c.homeCopies()
	a.keepHome(c.server["PROFILE_HOME"])
	before, data, err := c.pack(home, asked)
	saved := ""
	if err == nil {
		saved, err = c.store("pre-restore", data)
	}
	if err != nil {
		return die("restore not started: could not take the automatic backup first (%v)", err)
	}
	note := "id=" + asked["id"] + " result=%s pre=" + saved
	notes, err := c.restore(a, home)
	if err != nil {
		how := c.rollBack(before, home)
		c.logAction("backup_restore", fmt.Sprintf(note, "failed"))
		return die("restore failed: %v. %s (automatic backup %s).", err, how, saved)
	}
	if strings.HasPrefix(asked["id"], "upload-") {
		_ = os.Remove(a.path)
	}
	c.logAction("backup_restore", fmt.Sprintf(note, "ok"))
	st := c.health()
	maps.Copy(st, map[string]any{
		"ok": true, "id": asked["id"], "pre_restore": saved, "files": len(a.files), "clients": len(clientNames(a.files)), "notes": notes,
	})
	return c.answer(st)
}

func (c *Call) restore(a *archive, home string) (notes []string, err error) {
	notes = []string{}
	if err = c.putFiles(a.files, home, a.keeps); err == nil {
		err = c.load()
	}
	if err == nil {
		if err := c.restartWireGuard(); err != nil {
			return nil, err
		}
		st := c.loadNet()
		err = c.applyNetwork(st)
		if r := refusal(""); errors.As(err, &r) && st.LANAccess { // that network is not here
			st.LANAccess = false
			err = cmp.Or(c.saveNet(st), c.applyNetwork(st))
			notes = append(notes, fmt.Sprintf("Devices could reach the network of the other server. Here that is off now: %s.", r))
		}
		if len(a.left) > 0 {
			notes = append(notes, "Left out of the WireGuard file, because it would run as root here: "+strings.Join(a.left, "; ")+".")
		}
	}
	if err != nil {
		err = fmt.Errorf("writing files failed: %w", err)
	}
	return notes, err
}

// rollBack puts back what was here before, and says how that went.
func (c *Call) rollBack(before map[string]savedFile, home string) string {
	err := c.putFiles(before, home, func(string) bool { return false })
	if err == nil {
		err = c.load()
	}
	if err != nil {
		log.Printf("ERROR restore: putting the old files back failed: %v", err)
		return fmt.Sprintf("rollback FAILED too (%v); restore the pre-restore backup by hand", err)
	}
	err = c.restartWireGuard()
	_ = c.applyNetwork(c.loadNet())
	if err != nil {
		return fmt.Sprintf("files rolled back, but WireGuard is not verified after rollback: %v", err)
	}
	return "rolled back; WireGuard verified on the previous files"
}
