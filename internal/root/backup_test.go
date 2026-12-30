package root

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/secretbox"
)

const linkKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"

func files(texts map[string]string) map[string]savedFile {
	out := map[string]savedFile{}
	for name, text := range texts {
		out[name] = savedFile{[]byte(text), 0o600}
	}
	return out
}

// crafted is an archive with these files, a manifest that change can spoil, and more members after them.
func crafted(t *testing.T, texts map[string]string, change func(map[string]any), more ...tar.Header) []byte {
	t.Helper()
	list := []any{}
	for name, text := range texts {
		list = append(list, map[string]any{"path": name, "sha256": sum([]byte(text)), "size": len(text)})
	}
	about := map[string]any{"format": backupFormat, "format_version": 1, "created": 1700000000, "server": "box", "files": list}
	if change != nil {
		change(about)
	}
	raw, _ := json.Marshal(about)
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	put := func(h tar.Header, data []byte) {
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if about["format"] != nil {
		put(tar.Header{Name: "manifest.json", Size: int64(len(raw))}, raw)
	}
	for name, text := range texts {
		put(tar.Header{Name: name, Size: int64(len(text)), Mode: 0o640}, []byte(text))
	}
	for _, h := range more {
		put(h, make([]byte, h.Size))
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = gz.Close()
	return out.Bytes()
}

func small(more ...string) map[string]string {
	out := map[string]string{serverArc: "INTERFACE=wg1\n", "wireguard/wg1.conf": "[Interface]\n"}
	for i := 0; i < len(more); i += 2 {
		out[more[i]] = more[i+1]
	}
	return out
}

func TestArchiveRefused(t *testing.T) {
	set := func(key string, value any) func(map[string]any) {
		return func(about map[string]any) { about[key] = value }
	}
	entry := func(key string, value any) func(map[string]any) {
		return func(about map[string]any) { about["files"].([]any)[0].(map[string]any)[key] = value }
	}
	member := func(name string, kind byte, size int64) []byte {
		return crafted(t, small(), nil, tar.Header{Name: name, Typeflag: kind, Size: size, Linkname: "/etc/shadow"})
	}
	good := crafted(t, small(), nil)
	many, big := make([]tar.Header, maxMembers), make([]tar.Header, 17)
	for i := range many {
		many[i] = tar.Header{Name: "wireguard/", Typeflag: tar.TypeDir}
	}
	for i := range big {
		big[i] = tar.Header{Name: fmt.Sprint("wireguard/", i), Size: maxFile}
	}
	for want, data := range map[string][]byte{
		"archive is larger than 32 MiB":              make([]byte, maxUpload+1),
		"not a .tar.gz archive":                      []byte("PK"),
		"archive is damaged or not a tar.gz":         good[:len(good)/2],
		"too many files in the archive (over 4096)":  crafted(t, small(), nil, many...),
		"/etc/passwd: absolute path":                 member("/etc/passwd", tar.TypeReg, 0),
		"wireguard/../../x: path goes outside":       member("wireguard/../../x", tar.TypeReg, 0),
		"wireguard/a: symlink not allowed":           member("wireguard/a", tar.TypeSymlink, 0),
		"wireguard/b: hard link not allowed":         member("wireguard/b", tar.TypeLink, 0),
		"wireguard/c: device file not allowed":       member("wireguard/c", tar.TypeChar, 0),
		"wireguard/d: FIFO not allowed":              member("wireguard/d", tar.TypeFifo, 0),
		"wireguard/e: special file not allowed":      member("wireguard/e", tar.TypeCont, 0),
		"wireguard/f: file larger than 8 MiB":        member("wireguard/f", tar.TypeReg, maxFile+1),
		"archive unpacks to more than 128 MiB":       crafted(t, small(), nil, big...),
		"wireguard/wg1.conf: appears twice":          member("wireguard/wg1.conf", tar.TypeReg, 0),
		"no manifest.json":                           crafted(t, small(), set("format", nil)),
		"evil: not part of a backup":                 member("evil/", tar.TypeDir, 0),
		"state/secret.json: not part of a backup":    member("state/secret.json", tar.TypeReg, 0),
		"links/61.key: not part of a backup":         member("links/61.key", tar.TypeReg, 0),
		"home-configs/a.txt: not part of a backup":   member("home-configs/a.txt", tar.TypeReg, 0),
		"wireguard/a b: unexpected file name":        member("wireguard/a b", tar.TypeReg, 0),
		"a/b/c/d/e/f/g: unexpected file name":        member("a/b/c/d/e/f/g", tar.TypeReg, 0),
		"links/1.key: the content is not":            crafted(t, small("links/1.key", "x"), nil),
		"wireguard/x: in the archive but not":        member("wireguard/x", tar.TypeReg, 0),
		"(manifest format)":                          crafted(t, small(), set("format", 5)),
		"no valid format_version":                    crafted(t, small(), set("format_version", "1")),
		"backup format 3 is newer than this app":     crafted(t, small(), set("format_version", 3)),
		"manifest has no file list":                  crafted(t, small(), set("files", []any{"x"})),
		"lists a file twice or without a path":       crafted(t, small(), entry("path", 5)),
		"wireguard/y: in the manifest but missing":   crafted(t, small(), entry("path", "wireguard/y")),
		"size does not match the manifest":           crafted(t, small(), entry("size", 5)),
		"checksum does not match the manifest":       crafted(t, small(), entry("sha256", "")),
		"manifest server is not text":                crafted(t, small(), set("server", 5)),
		"manifest created time is not a number":      crafted(t, small(), set("created", "now")),
		"no server settings (settings/server.conf)":  crafted(t, map[string]string{"wireguard/wg0.conf": ""}, nil),
		"bad INTERFACE in the backup's":              crafted(t, small(serverArc, "INTERFACE=a/b\n"), nil),
		"no WireGuard config (wg0.conf) in the back": crafted(t, small(serverArc, "PORT=1\n"), nil),
	} {
		if _, err := readArchive(data, ""); err == nil || !strings.HasPrefix(err.Error(), "backup rejected: ") || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	if _, err := readArchive(good, ""); err != nil {
		t.Error(err)
	}
}

// everything is what the folders hold, without the backups.
func allOfIt(t *testing.T, c *Call) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, dir := range []string{c.Etc, c.WG, c.State} {
		_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && filepath.Base(filepath.Dir(path)) != "backups" {
				st, _ := d.Info()
				out[path] = st.Mode().String() + readText(path)
			}
			return err
		})
	}
	return out
}

func TestBackupThereAndBack(t *testing.T) {
	c := testCall(t)
	link := c.place("links/2.key", "")
	for path, text := range map[string]string{
		c.netFile(): "{}", c.place(adminArc, ""): `{"user": "admin"}`, link: linkKey, c.place("links/3.key", ""): "damaged",
	} {
		if err := writeNew(path, text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now, data, err := c.pack("", map[string]string{"server": "box", "version": "4.2.0"})
	if err != nil || len(now) != 7 {
		t.Fatal(err, names(now)) // without the damaged one
	}
	a, err := readArchive(data, "")
	if err != nil || a.Server != "box" || a.App != "4.2.0" || a.Clients != 2 || a.Version != backupVersion || len(a.files) != 7 {
		t.Fatal(err, a)
	}
	a.files["state/online.json"] = savedFile{[]byte("{}"), 0o600} // of a version before 4.0: it goes nowhere
	if err := os.Remove(c.place("links/3.key", "")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{c.netFile(), c.serverConf()} {
		if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // as they are on a server
			t.Fatal(err)
		}
	}
	then := allOfIt(t, c)
	_ = os.Remove(link)
	for _, path := range []string{c.profile("tv"), c.profile("phone"), c.netFile(), c.serverConf()} {
		if err := writeNew(path, "INTERFACE=wg5\n", 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.putFiles(a.files, "", a.keeps); err != nil {
		t.Fatal(err)
	}
	if got := allOfIt(t, c); !maps.Equal(got, then) {
		t.Errorf("got %v\nwant %v", got, then)
	}

	// The admin's account and the links' keys are never lost to a backup that has none.
	bare := &archive{files: files(small())}
	for arc, keeps := range map[string]bool{adminArc: true, "links/2.key": true, "state/clients.json": true, "wireguard/old": false} {
		if bare.keeps(arc) != keeps {
			t.Error(arc)
		}
	}

	// One that cannot be put in place, after others were: the way back leaves nothing of it.
	before, err := c.collect("")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(c.WG, "taken", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := c.putFiles(files(small("wireguard/taken", "x", "links/9.key", linkKey)), "", bare.keeps); err == nil {
		t.Fatal("a file replaced a folder")
	}
	if err := c.putFiles(before, "", func(string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if got := allOfIt(t, c); !maps.Equal(got, then) {
		t.Errorf("after the way back: got %v\nwant %v", got, then)
	}
}

// A backup does not choose a folder on this server: copies of the profiles go where they went before, or nowhere.
func TestABackupChoosesNoFolder(t *testing.T) {
	const theirs = "INTERFACE=wg1\nPROFILE_HOME=/srv/theirs\nPORT=51820\n"
	for own, want := range map[string]string{
		"": "INTERFACE=wg1\nPORT=51820\n", "/srv/ours": "INTERFACE=wg1\nPORT=51820\nPROFILE_HOME=/srv/ours\n", "/srv/theirs": theirs,
	} {
		a, err := readArchive(crafted(t, small(serverArc, theirs), nil), "")
		if err != nil {
			t.Fatal(err)
		}
		a.keepHome(own)
		if got := string(a.files[serverArc].data); got != want || a.server["PROFILE_HOME"] != own || a.server["PORT"] != "51820" {
			t.Errorf("%q: %q %v", own, got, a.server)
		}
	}
}

func TestTwoFactorInBackup(t *testing.T) {
	c := testCall(t)
	secret, err := secretbox.Seal("TOTPSECRET", "admin.totp", c.State)
	if err != nil {
		t.Fatal(err)
	}
	all := files(map[string]string{adminArc: `{"user": "a", "totp": {"secret": "` + secret + `", "last_step": 5}, "totp_pending": null}`})
	if got := string(c.portable(all)[adminArc].data); got != `{"totp":{"last_step":5,"secret":"TOTPSECRET"},"totp_pending":null,"user":"a"}` {
		t.Error(got)
	}
	if !bytes.Contains(all[adminArc].data, []byte(secret)) {
		t.Error("the server's own file was opened too")
	}
	if err := os.Remove(filepath.Join(c.State, "master.key")); err != nil {
		t.Fatal(err)
	}
	if got := string(c.portable(all)[adminArc].data); got != `{"totp_pending":null,"user":"a"}` {
		t.Error(got)
	}
}

func TestStoredBackups(t *testing.T) {
	c := testCall(t)
	if err := os.Mkdir(c.State, 0o700); err != nil {
		t.Fatal(err)
	}
	c.in = bytes.NewReader(crafted(t, small(), nil))
	if err := c.cmdBackupStage(nil); err != nil {
		t.Fatal(err)
	}
	var shown struct{ ID string }
	if err := json.Unmarshal(c.out.Bytes(), &shown); err != nil || strings.Contains(c.out.String(), "Interface") {
		t.Fatal(err, c.out.String())
	}
	if err := c.cmdBackupPreview([]string{"id=" + shown.ID}); err != nil {
		t.Error(err)
	}
	// An upload that nobody restored goes with the next one after an hour.
	late := time.Now().Add(-61 * time.Minute)
	if err := os.Chtimes(filepath.Join(c.State, "backups", shown.ID+".tar.gz"), late, late); err != nil {
		t.Fatal(err)
	}
	if _, err := c.store("upload", nil); err != nil {
		t.Fatal(err)
	}
	for args, want := range map[string]string{
		"id=" + shown.ID: "no such backup: " + shown.ID, "id=../../etc/shadow": "bad backup id", "": "bad backup id", "server=a b": "bad server",
	} {
		if err := c.cmdBackupPreview(strings.FieldsFunc(args, func(r rune) bool { return r == '|' })); err == nil || err.Error() != want {
			t.Error(args, err)
		}
	}
	for range 7 {
		if _, err := c.store("pre-restore", nil); err != nil {
			t.Fatal(err)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(c.State, "backups", "pre-restore-*")); len(left) != 5 {
		t.Error(left)
	}
}
