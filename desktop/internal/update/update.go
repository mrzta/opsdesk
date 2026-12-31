// Package update brings a newer, signed installer. The app downloads and checks it; the VPN
// service copies it into its own folder and checks it again before it runs it. No app token is
// ever sent here.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"wintray/brand"
)

//go:embed pubkey.txt
var keyFile string

const (
	maxPackage = 60 << 20
	maxText    = 4 << 10
	// Accepted is the name of the one checked installer in the service's own folder.
	Accepted = "next.msi"
)

var newName = "new-*.msi"

// Releases is where this app's releases are published. The server says it too; this is for when it cannot.
var Releases = "https://github.com/mrzta/opsdesk-vpn"

const maxFeed = 2 << 20

// Source is a release: one that the server last saw, as app.status "tray" says it, or one from the release page. That one has the SHA-256 of its file
// as well, and when the page was read, by the clock of its web server.
type Source struct {
	Version string
	URL     string
	Sum     string
	At      time.Time
}

// Updater checks releases.
type Updater struct {
	Key     ed25519.PublicKey // empty: updates are off
	Current string
	HTTP    *http.Client // nil: a normal client with system certificates
	// File is the name of this program's file in a release. nil: the installer for Windows. A release has the files of all apps, each
	// with its own signature, and one app takes only its own.
	File func(version string) string
}

func (u Updater) file(version string) string {
	if u.File != nil {
		return u.File(version)
	}
	return brand.This.MSI(version)
}

// New is the updater of this build.
func New(current string) Updater { return Updater{Key: ParseKey(keyFile), Current: current} }

// ParseKey reads pubkey.txt: comment lines and at most one base64 key. Anything else is no key.
func ParseKey(text string) ed25519.PublicKey {
	var found []string
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			found = append(found, line)
		}
	}
	if len(found) != 1 {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(found[0])
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil
	}
	return raw
}

// Off says why this build cannot update itself, or "" when it can.
func (u Updater) Off() string {
	if len(u.Key) != ed25519.PublicKeySize {
		return "no signing key in this build"
	}
	if _, ok := parse(u.Current); !ok {
		return "development build"
	}
	return ""
}

// Message is what a release signature covers.
func Message(version, sum string) []byte {
	return []byte(brand.This.UpdateID + "\n" + version + "\n" + sum + "\n")
}

func parse(v string) (n [3]uint64, ok bool) {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return n, false
	}
	for i, p := range parts {
		x, err := strconv.ParseUint(p, 10, 32)
		if err != nil || strconv.FormatUint(x, 10) != p {
			return n, false
		}
		n[i] = x
	}
	return n, true
}

// Newer reports whether want is strictly newer than the running version.
func (u Updater) Newer(want string) bool {
	a, ok1 := parse(u.Current)
	b, ok2 := parse(want)
	if !ok1 || !ok2 {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return b[i] > a[i]
		}
	}
	return false
}

// Staged is a downloaded and verified installer.
type Staged struct {
	Version   string
	Path      string
	Signature string // base64, as published
	Sum       string // its SHA-256
}

func signature(text string) ([]byte, error) {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("The signature of the new version is not valid.")
	}
	return sig, nil
}

// Verify checks the file at path against the signature and the version.
func (u Updater) Verify(version, sigText, path string) error {
	if u.Off() != "" || !u.Newer(version) {
		return errors.New("That is not a newer version, so it was not installed.")
	}
	sig, err := signature(sigText)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return errors.New("The downloaded file could not be read.")
	}
	defer f.Close()
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f, maxPackage+1)); err != nil || n > maxPackage {
		return errors.New("The downloaded file could not be read.")
	}
	if !ed25519.Verify(u.Key, Message(version, hex.EncodeToString(h.Sum(nil))), sig) {
		return errors.New("The signature of the new version is not valid, so it was not installed.")
	}
	return nil
}

// LocalPackage says whether a path handed to the service may be read at all: a plain .msi file
// on a drive of this PC. No share, no device name, no alternate data stream, no link.
func LocalPackage(path string) error {
	rest := strings.TrimPrefix(path, filepath.VolumeName(path))
	if len(path) > 1024 || !filepath.IsAbs(path) || path != filepath.Clean(path) ||
		strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//") ||
		strings.Contains(rest, ":") || !strings.EqualFold(filepath.Ext(path), ".msi") {
		return errors.New("That is not an installer on this PC.")
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() || info.Size() > maxPackage {
		return errors.New("That is not an installer on this PC.")
	}
	return nil
}

// Accept is the service's half: it copies the file into dir, which only Windows and
// administrators may write, and checks signature and version on that copy. It returns the copy.
func (u Updater) Accept(path, version, sigText, dir string) (string, error) {
	if why := u.Off(); why != "" {
		return "", errors.New("Updates are off: " + why + ".")
	}
	if !u.Newer(version) {
		return "", errors.New("That is not a newer version, so it was not installed.")
	}
	if err := LocalPackage(path); err != nil {
		return "", err
	}
	in, err := os.Open(path)
	if err != nil {
		return "", errors.New("The downloaded file could not be read.")
	}
	defer in.Close()
	final := filepath.Join(dir, Accepted)
	tmp := final + ".new"
	_ = os.Remove(tmp)
	_ = os.Remove(final)
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", errors.New("The new version could not be saved.")
	}
	defer os.Remove(tmp) // gone already when it went into place
	n, err := io.Copy(out, io.LimitReader(in, maxPackage+1))
	if errors.Join(err, out.Sync(), out.Close()) != nil || n > maxPackage {
		return "", errors.New("The new version could not be saved.")
	}
	if err := u.Verify(version, sigText, tmp); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, final); err != nil {
		return "", errors.New("The new version could not be saved.")
	}
	return final, nil
}

var errGone = errors.New("The release page does not have the file of the new version.")

// get copies at most limit bytes of one https file into w, and says what time it is at the web server.
func (u Updater) get(ctx context.Context, address string, limit int64, w io.Writer) (at time.Time, err error) {
	p, err := url.Parse(address)
	if err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil {
		return at, errors.New("The update address is not a safe https address.")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return at, errors.New("The update address is not valid.")
	}
	client := http.Client{}
	if u.HTTP != nil {
		client = *u.HTTP
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) >= 5 {
			return errors.New("redirect refused")
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return at, errors.New("The update could not be downloaded.")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return at, errGone
	}
	if resp.StatusCode != http.StatusOK {
		return at, fmt.Errorf("The update could not be downloaded (HTTP %d).", resp.StatusCode)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return at, errors.New("The update download was cut off.")
	}
	if n > limit {
		return at, errors.New("The update is too large.")
	}
	at, _ = http.ParseTime(resp.Header.Get("Date"))
	return at, nil
}

func (u Updater) text(ctx context.Context, address string) (string, error) {
	var b strings.Builder
	_, err := u.get(ctx, address, maxText, &b)
	return b.String(), err
}

// sum is what the release at base says its installer's SHA-256 is.
func (u Updater) sum(ctx context.Context, base, version string) (string, error) {
	sums, err := u.text(ctx, base+"SHA256SUMS")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(sums, "\n") {
		if f := strings.Fields(line); len(f) == 2 && strings.TrimPrefix(f[1], "*") == u.file(version) {
			return strings.ToLower(f[0]), nil
		}
	}
	return "", errGone
}

// Published is the newest release of this app on GitHub's public list, read without an account or a token. Of one that is newer than this app it also
// reads the checksum. One whose files are not there does not count: it was taken back, or they are still on their way.
func (u Updater) Published(ctx context.Context) (Source, error) {
	var b strings.Builder
	at, err := u.get(ctx, Releases+"/releases.atom", maxFeed, &b)
	if err != nil {
		return Source{}, errors.New("The list of releases on GitHub could not be read.")
	}
	var all []string
	for _, part := range strings.Split(b.String(), "/releases/tag/desktop-v")[1:] {
		if version, _, _ := strings.Cut(part, `"`); (Updater{Current: "0.0.0"}).Newer(version) && !slices.Contains(all, version) {
			all = append(all, version)
		}
	}
	if len(all) == 0 {
		return Source{}, errors.New("GitHub lists no release of this app.")
	}
	slices.SortFunc(all, func(a, b string) int {
		if (Updater{Current: b}).Newer(a) {
			return -1
		}
		return 1
	})
	for _, version := range all {
		src := Source{Version: version, URL: Releases + "/releases/download/desktop-v" + version + "/", At: at}
		if !u.Newer(version) {
			return src, nil
		}
		if src.Sum, err = u.sum(ctx, src.URL, version); err == nil {
			return src, nil
		}
		if !errors.Is(err, errGone) {
			return Source{}, err
		}
	}
	return Source{Version: u.Current, At: at}, nil
}

// Fetch downloads the release into a new file in dir and verifies it. A source with a checksum takes only that file.
func (u Updater) Fetch(ctx context.Context, src Source, dir string) (_ *Staged, err error) {
	if why := u.Off(); why != "" {
		return nil, errors.New("Updates are off: " + why + ".")
	}
	if !u.Newer(src.Version) {
		return nil, errors.New("That is not a newer version.")
	}
	base := strings.TrimSuffix(src.URL, "/") + "/"
	name := u.file(src.Version)
	sigText, err := u.text(ctx, base+name+".sig")
	if err != nil {
		return nil, err
	}
	sig, err := signature(sigText)
	if err != nil {
		return nil, err
	}
	want, err := u.sum(ctx, base, src.Version)
	if err != nil {
		return nil, err
	}
	if src.Sum != "" && src.Sum != want {
		return nil, errors.New("The file of the new version was replaced meanwhile, so it was not installed.")
	}
	if !ed25519.Verify(u.Key, Message(src.Version, want), sig) {
		return nil, errors.New("The signature of the new version is not valid, so it was not installed.")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, errors.New("The new version could not be saved.")
	}
	f, err := os.CreateTemp(dir, newName)
	if err != nil {
		return nil, errors.New("The new version could not be saved.")
	}
	s := &Staged{Version: src.Version, Path: f.Name(), Signature: strings.TrimSpace(sigText), Sum: want}
	defer func() {
		f.Close()
		if err != nil {
			os.Remove(s.Path)
		}
	}()
	h := sha256.New()
	if _, err = u.get(ctx, base+url.PathEscape(name), maxPackage, io.MultiWriter(f, h)); err != nil {
		return nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return nil, errors.New("The downloaded file does not match its SHA-256, so it was not installed.")
	}
	if err = f.Close(); err != nil {
		return nil, errors.New("The new version could not be saved.")
	}
	if err = u.Verify(s.Version, s.Signature, s.Path); err != nil {
		return nil, err
	}
	return s, nil
}

// Clean removes what earlier downloads left in dir.
func Clean(dir string) {
	left, _ := filepath.Glob(filepath.Join(dir, newName))
	for _, p := range left {
		_ = os.Remove(p)
	}
}
