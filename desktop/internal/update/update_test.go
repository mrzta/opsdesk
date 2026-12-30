package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wintray/brand"
)

func TestUpdate(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil) // lives only in this test
	_, other, _ := ed25519.GenerateKey(nil)
	msi := []byte("new installer")
	sum := sha256.Sum256(msi)
	hexSum := hex.EncodeToString(sum[:])

	var signer ed25519.PrivateKey
	var signed, asked, mode string
	signText := func() string {
		return base64.StdEncoding.EncodeToString(ed25519.Sign(signer, Message(signed, hexSum)))
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("a token was sent to the download server")
		}
		switch r.URL.Path {
		case "/" + brand.This.MSI(asked) + ".sig":
			fmt.Fprint(w, signText())
		case "/SHA256SUMS":
			fmt.Fprintf(w, "%s  %s\n%064d  the-android-app.apk\n%064d  the-ubuntu-app.snap\n", hexSum, brand.This.MSI(asked), 1, 2) // one release has all apps
		default:
			switch mode {
			case "changed":
				w.Write([]byte("evil installer"))
			case "cut":
				w.Header().Set("Content-Length", "100")
				w.Write(msi)
			case "http":
				http.Redirect(w, r, "http://example.invalid/x", http.StatusFound)
			default:
				w.Write(msi)
			}
		}
	}))
	defer srv.Close()
	u := Updater{Key: pub, Current: "1.2.0", HTTP: srv.Client()}

	for _, c := range []struct {
		name, version, signed, mode string
		signer                      ed25519.PrivateKey
		key                         ed25519.PublicKey
		ok                          bool
	}{
		{"good", "1.10.0", "1.10.0", "", key, pub, true},
		{"wrong signature", "1.3.0", "1.3.0", "", other, pub, false},
		{"older signed as newer", "1.3.0", "1.1.0", "", key, pub, false},
		{"older", "1.1.9", "1.1.9", "", key, pub, false},
		{"same", "1.2.0", "1.2.0", "", key, pub, false},
		{"changed file", "1.3.0", "1.3.0", "changed", key, pub, false},
		{"interrupted", "1.3.0", "1.3.0", "cut", key, pub, false},
		{"redirect to http", "1.3.0", "1.3.0", "http", key, pub, false},
		{"missing key", "1.3.0", "1.3.0", "", key, ParseKey("# only a comment\n"), false},
	} {
		signer, signed, asked, mode = c.signer, c.signed, c.version, c.mode
		dir := t.TempDir()
		v := u
		v.Key = c.key
		_, err := v.Fetch(context.Background(), Source{Version: c.version, URL: srv.URL + "/"}, dir)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v", c.name, err)
		}
		if left, _ := os.ReadDir(dir); !c.ok && len(left) != 0 {
			t.Errorf("%s: a file was left behind", c.name)
		}
	}

	// The one that waited is the only one that installs by itself.
	signer, signed, asked, mode = key, "1.3.0", "1.3.0", ""
	src := Source{Version: "1.3.0", URL: srv.URL + "/", Sum: hexSum}
	if s, err := u.Fetch(context.Background(), src, t.TempDir()); err != nil || !s.Same(src) || s.Same(Source{Version: "1.3.0", Sum: "ab"}) || s.Same(Source{}) {
		t.Errorf("the file that waited: %+v %v", s, err)
	}
	src.Sum = strings.Repeat("0", 64)
	if _, err := u.Fetch(context.Background(), src, t.TempDir()); err == nil || !strings.Contains(err.Error(), "replaced") {
		t.Errorf("a file that was replaced meanwhile: %v", err)
	}

	// The service's half trusts nothing about the path, the version or the signature it is given.
	signer, signed = key, "1.3.0"
	good := signText()
	from, into := t.TempDir(), t.TempDir()
	path := filepath.Join(from, "x.msi")
	for _, p := range []string{path, filepath.Join(from, "x.exe"), filepath.Join(from, "evil.msi")} {
		content := msi
		if filepath.Base(p) == "evil.msi" {
			content = []byte("evil installer")
		}
		os.WriteFile(p, content, 0o600)
	}
	os.Symlink(path, filepath.Join(from, "link.msi"))
	for name, c := range map[string]struct{ path, version, sig string }{
		"a share":       {`\\server\share\x.msi`, "1.3.0", good},
		"relative":      {"x.msi", "1.3.0", good},
		"not an msi":    {filepath.Join(from, "x.exe"), "1.3.0", good},
		"a stream":      {path + ":stream.msi", "1.3.0", good},
		"a link":        {filepath.Join(from, "link.msi"), "1.3.0", good},
		"not clean":     {from + "/../" + filepath.Base(from) + "/x.msi", "1.3.0", good},
		"changed":       {filepath.Join(from, "evil.msi"), "1.3.0", good},
		"unsigned":      {path, "1.3.0", ""},
		"other version": {path, "1.4.0", good},
		"older":         {path, "1.1.0", good},
	} {
		if got, err := u.Accept(c.path, c.version, c.sig, into); err == nil {
			t.Errorf("%s was accepted as %s", name, got)
		}
		if left, _ := os.ReadDir(into); len(left) != 0 {
			t.Errorf("%s: a file was left in the service's folder", name)
		}
	}
	got, err := u.Accept(path, "1.3.0", good, into)
	if data, _ := os.ReadFile(got); err != nil || filepath.Dir(got) != into || string(data) != string(msi) {
		t.Errorf("good installer: %q %v", got, err)
	}
}

func TestReasons(t *testing.T) {
	log := "Action start 14:10:17: Configure.\r\nCustomAction Configure returned actual error code 1\r\nAction ended 14:10:18: InstallFinalize. Return value 3.\r\nProperty(S): x = y\r\n"
	wide := []byte{0xFF, 0xFE}
	for _, r := range log {
		wide = append(wide, byte(r), 0)
	}
	for _, in := range [][]byte{[]byte(log), wide} {
		got := Reasons(in)
		if len(got) != 3 || got[1] != "CustomAction Configure returned actual error code 1" {
			t.Fatalf("got %q", got)
		}
	}
	if got := Reasons([]byte{0xFF, 0xFE}); len(got) != 0 {
		t.Fatalf("an empty log gives %q", got)
	}
}

// The app finds its newest version by itself, whatever order the list is in and whatever else is in it.
func TestPublished(t *testing.T) {
	list := ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", "Mon, 04 Jan 2027 08:00:00 GMT")
		if v, ok := strings.CutPrefix(path.Dir(r.URL.Path), "/releases/download/desktop-v"); ok && path.Base(r.URL.Path) == "SHA256SUMS" {
			fmt.Fprintf(w, "AB%s  %s\n", v, brand.This.MSI(v))
			return
		}
		if r.URL.Path != "/releases.atom" {
			t.Error(r.URL.Path)
		}
		for _, tag := range strings.Fields(list) {
			fmt.Fprintf(w, "<entry><link href=\"https://x.example/releases/tag/%s\"/></entry>\n", tag)
		}
	}))
	defer srv.Close()
	before := Releases
	Releases = srv.URL
	defer func() { Releases = before }()
	u := Updater{Current: "4.1.0", HTTP: srv.Client()}
	for tags, want := range map[string]string{
		"desktop-v4.1.1 android-v4.9.0 desktop-v4.0.1":     "4.1.1",
		"desktop-v4.9.9 desktop-v4.10.0 desktop-v4.11.0-x": "4.10.0",
		"android-v4.1.1 v9.0.0":                            "",
		"":                                                 "",
	} {
		list = tags
		got, err := u.Published(context.Background())
		if got.Version != want || (err != nil) != (want == "") ||
			want != "" && (got.URL != srv.URL+"/releases/download/desktop-v"+want+"/" || got.Sum != "ab"+want || got.At.Unix() != 1799049600) {
			t.Errorf("%q: %+v %v", tags, got, err)
		}
	}
	srv.Close()
	if _, err := u.Published(context.Background()); err == nil {
		t.Error("no list, and nothing was said")
	}
}

// A release is taken back: its tag can still be listed when its files are gone. That is an answer, so the day starts again when they come back. No answer
// at all changes nothing.
func TestTakenBack(t *testing.T) {
	status, name, now := 200, brand.This.MSI("4.2.0"), time.Date(2027, 1, 4, 8, 0, 0, 0, time.UTC)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", now.Format(http.TimeFormat))
		if r.URL.Path == "/releases.atom" {
			fmt.Fprint(w, "<entry><link href=\"https://x.example/releases/tag/desktop-v4.2.0\"/></entry>\n")
			return
		}
		w.WriteHeader(status)
		fmt.Fprintf(w, "abcd  %s\n", name)
	}))
	defer srv.Close()
	before := Releases
	Releases = srv.URL
	defer func() { Releases = before }()
	u := Updater{Current: "4.1.0", HTTP: srv.Client()}
	for how, away := range map[string]struct {
		status int
		name   string
		again  bool // the day starts again
	}{
		"the files are gone": {404, name, true}, "for good": {410, name, true}, "this app's file is gone": {200, "other.msi", true}, "the page has a fault": {503, name, false},
	} {
		var seen Seen
		look := func(after time.Duration) (Source, error) {
			now = now.Add(after)
			src, err := u.Published(context.Background())
			if err == nil { // as looked in the app does
				seen = seen.Note(src)
			}
			return src, err
		}
		if src, err := look(0); err != nil || src.Sum != "abcd" {
			t.Fatal(src, err)
		}
		status, name = away.status, away.name
		src, err := look(time.Hour)
		if (err == nil) != away.again || away.again && (src.Version != "4.1.0" || src.Sum != "") {
			t.Errorf("%s: %+v %v", how, src, err)
		}
		if away.again && !(Staged{Version: "4.2.0", Sum: "abcd"}).Gone(src, true) {
			t.Errorf("%s, and the one that somebody wanted still installs", how)
		}
		status, name = 200, brand.This.MSI("4.2.0")
		if src, err = look(24 * time.Hour); err != nil || seen.Ripe(src) == away.again {
			t.Errorf("%s: a day later it is ripe: %v, %v", how, seen.Ripe(src), err)
		}
	}
	// An older one that is there still counts.
	name = brand.This.MSI("4.1.5")
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/releases.atom":
			for _, v := range []string{"4.1.5", "4.2.0", "4.0.0", "4.1.5"} {
				fmt.Fprintf(w, "<entry><link href=\"https://x.example/releases/tag/desktop-v%s\"/></entry>\n", v)
			}
		case strings.Contains(r.URL.Path, "v4.1.5/"):
			fmt.Fprintf(w, "abcd  %s\n", name)
		default:
			http.NotFound(w, r)
		}
	})
	if src, err := u.Published(context.Background()); err != nil || src.Version != "4.1.5" || src.Sum != "abcd" {
		t.Error("the newest was taken back, and the one before is not found:", src, err)
	}
	s := Staged{Version: "4.2.0", Sum: "abcd"}
	for i, want := range []struct {
		now             Source
		byItself, asked bool
	}{
		{Source{Version: "4.2.0", Sum: "abcd"}, false, false}, {Source{Version: "4.2.0", Sum: "ffff"}, true, true},
		{Source{Version: "4.3.0", Sum: "ffff"}, true, false}, {Source{Version: "4.1.0"}, true, true},
	} {
		if s.Gone(want.now, false) != want.byItself || s.Gone(want.now, true) != want.asked {
			t.Error(i, s.Gone(want.now, false), s.Gone(want.now, true))
		}
	}
}
