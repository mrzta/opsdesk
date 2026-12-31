//go:build linux

package ui

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/update"
)

// The package takes a newer one from the release page only when the project's key signed that file for that version.
func TestThePackageUpdatesItself(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil) // lives only in this test
	_, other, _ := ed25519.GenerateKey(nil)
	deb := []byte("the new package")
	sum := sha256.Sum256(deb)
	hexSum := hex.EncodeToString(sum[:])
	file := func(version string) string { return brand.This.Deb(version, "amd64") }

	newest, signedBy, signedAs, served := "4.21.3", key, "4.21.3", deb
	var asked []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("something of this PC was sent to the release page")
		}
		at := "/releases/download/desktop-v" + newest + "/"
		switch r.URL.Path {
		case "/releases.atom":
			fmt.Fprintf(w, `<link href="https://github.com/x/y/releases/tag/desktop-v%s"/><link href="https://github.com/x/y/releases/tag/android-v9.9.9"/>`, newest)
		case at + "SHA256SUMS": // one release has all apps: the installer for Windows is not what this one takes
			fmt.Fprintf(w, "%064d  %s\n%s  %s\n%064d  %s\n", 1, brand.This.MSI(newest), hexSum, file(newest), 2, brand.This.Deb(newest, "arm64"))
		case at + file(newest) + ".sig":
			fmt.Fprint(w, base64.StdEncoding.EncodeToString(ed25519.Sign(signedBy, update.Message(signedAs, hexSum))))
		case at + file(newest):
			w.Write(served)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	wasAt, wasVersion := update.Releases, core.Version
	update.Releases, core.Version = srv.URL, "4.21.0"
	t.Cleanup(func() { update.Releases, core.Version = wasAt, wasVersion })

	var installed [][]byte
	var timer []string
	enabled := "enabled"
	start := func() *screen {
		s := newScreen(t, "")
		dir := filepath.Join(t.TempDir(), "update")
		s.upd = &updates{
			new: func(current string) update.Updater {
				return update.Updater{Key: pub, Current: current, HTTP: srv.Client(), File: file}
			},
			dir: dir,
			install: func(path string) error {
				data, err := os.ReadFile(path)
				info, _ := os.Stat(path)
				if err != nil || !strings.HasSuffix(path, ".deb") || filepath.Dir(path) != dir || info.Mode().Perm() != 0o644 {
					t.Errorf("what is installed: %s %v %v", path, info, err)
				}
				installed = append(installed, data)
				return nil
			},
			timer: func(args ...string) (string, error) {
				timer = append(timer, strings.Join(args, " "))
				if args[0] == "is-enabled" {
					return enabled, nil
				}
				return "", nil
			},
		}
		return s
	}
	left := func(s *screen) {
		t.Helper()
		if all, _ := os.ReadDir(s.upd.dir); len(all) != 0 {
			t.Errorf("a file stays behind: %v", all)
		}
	}

	// A newer one, signed: it is installed, as the file that was signed.
	s := start()
	if code := s.run([]string{"update"}); code != cliDone || len(installed) != 1 || string(installed[0]) != string(deb) {
		t.Fatalf("%d %s %q", code, s.errs, installed)
	}
	if !strings.Contains(s.out.String(), "Version 4.21.3 is installed, and was 4.21.0") || !strings.Contains(s.errs.String(), "The VPN stays on") {
		t.Errorf("%s %s", s.out, s.errs)
	}
	left(s)

	// Not signed by the project, signed for another version, another file than the one that was signed: nothing is installed.
	for name, wrong := range map[string]func(){
		"another key":     func() { signedBy = other },
		"another version": func() { signedAs = "4.21.2" },
		"another file":    func() { served = []byte("another package!") },
	} {
		signedBy, signedAs, served, installed = key, newest, deb, nil
		wrong()
		s := start()
		if code := s.run([]string{"update"}); code != cliNo || len(installed) != 0 || !strings.Contains(s.errs.String(), "not installed") {
			t.Errorf("%s: %d %s %d", name, code, s.errs, len(installed))
		}
		left(s)
	}
	signedBy, signedAs, served, installed = key, newest, deb, nil

	// Nothing newer, and an older one that somebody put there: nothing is fetched, and it says whether it looks again by itself.
	for _, v := range []string{"4.21.0", "4.20.9"} {
		newest, signedAs, asked = v, v, nil
		s := start()
		if code := s.run([]string{"update"}); code != cliDone || len(installed) != 0 ||
			s.out.String() != "This is the newest version, 4.21.0. It looks for a new one once a day.\n" {
			t.Errorf("%s: %d %q %s", v, code, s.out, s.errs)
		}
		if len(asked) != 1 || asked[0] != "/releases.atom" {
			t.Errorf("%s: asked %v", v, asked)
		}
	}
	enabled = "disabled"
	s = start()
	if s.run([]string{"update"}); !strings.Contains(s.out.String(), "It does not look for a new one by itself: sudo opsdesk-vpn update on.") {
		t.Errorf("%q", s.out)
	}
	newest, signedAs = "4.21.3", "4.21.3"

	// The release is there, and its files are still on their way: this version stays, without a complaint.
	missing := start()
	missing.upd.new = func(current string) update.Updater {
		return update.Updater{Key: pub, Current: current, HTTP: srv.Client(), File: func(string) string { return "not-there.deb" }}
	}
	if code := missing.run([]string{"update"}); code != cliDone || len(installed) != 0 {
		t.Errorf("%d %s", code, missing.errs)
	}

	// The package system says no: that is told, and the file does not stay.
	s = start()
	s.upd.install = func(string) error { return errors.New("The new version could not be installed: dpkg was interrupted") }
	if code := s.run([]string{"update"}); code != cliNo || !strings.Contains(s.errs.String(), "dpkg was interrupted") {
		t.Errorf("%d %s", code, s.errs)
	}
	left(s)

	// Off and on are the timer of the system. Only root, as for the update itself.
	timer = nil
	s = start()
	if s.run([]string{"update", "off"}) != cliDone || s.run([]string{"update", "on"}) != cliDone ||
		strings.Join(timer, "; ") != "disable --now --quiet opsdesk-vpn-update.timer; enable --now --quiet opsdesk-vpn-update.timer" {
		t.Errorf("%v %s", timer, s.errs)
	}
	if code := s.run([]string{"update", "sometimes"}); code != cliNo {
		t.Errorf("%d", code)
	}
	for _, args := range [][]string{{"update"}, {"update", "off"}} {
		s = start()
		s.root, installed, timer = false, nil, nil
		if code := s.run(args); code != cliNo || len(installed)+len(timer) != 0 || !strings.Contains(s.errs.String(), "sudo") {
			t.Errorf("%v without root: %d %s", args, code, s.errs)
		}
	}
	// A snap has the store for it.
	s = start()
	s.upd = nil
	if code := s.run([]string{"update"}); code != cliNo || !strings.Contains(s.errs.String(), "does not update itself here") {
		t.Errorf("%d %s", code, s.errs)
	}
	// A build of a developer has no version to compare.
	core.Version = "dev"
	s = start()
	if code := s.run([]string{"update"}); code != cliNo || !strings.Contains(s.errs.String(), "development build") {
		t.Errorf("%d %s", code, s.errs)
	}
}

// Each package takes its own file: the one with the window never becomes the one without, by an update.
func TestThePackageWithTheWindowTakesItsOwnFile(t *testing.T) {
	window := filepath.Join(t.TempDir(), "opsdesk-window")
	if got := debFile("4.23.0", window); got != "OpsDesk-VPN-4.23.0-"+runtime.GOARCH+".deb" {
		t.Errorf("without a window: %s", got)
	}
	if err := os.WriteFile(window, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := debFile("4.23.0", window); got != "OpsDesk-VPN-Desktop-4.23.0-"+runtime.GOARCH+".deb" {
		t.Errorf("with a window: %s", got)
	}
}
