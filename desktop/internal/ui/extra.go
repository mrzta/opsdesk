package ui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/logfile"
	"wintray/internal/payload"
	"wintray/internal/vpn/wire"
)

// dataDir is %APPDATA%\<folder>, or "" when APPDATA is not set.
func dataDir() string {
	base := os.Getenv("APPDATA")
	if base == "" {
		return ""
	}
	return filepath.Join(base, brand.This.Folder)
}

var appLogMu sync.Mutex

// appLog writes one line to the app's own log (update.log in its folder): faults, and failures
// that have nowhere else to go. Never with a token, a key or what someone typed.
func appLog(format string, a ...any) {
	appLogMu.Lock() // goroutines log too, and each line must stay whole
	defer appLogMu.Unlock()
	if dir := dataDir(); dir != "" {
		if l, err := logfile.OpenSize(filepath.Join(dir, "update.log"), 512<<10); err == nil {
			defer l.Close()
			l.Logf(format, a...)
		}
	}
}

// writeFile replaces path so that a crash or power cut leaves the old file or the new one,
// never half of one.
func writeFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("make the folder: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return fmt.Errorf("make a new file: %w", err)
	}
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	return nil
}

// setAside keeps a damaged file as name.damaged instead of quietly writing over it later, and
// says so in the log, so whoever looks into a problem still has it.
func setAside(path string, why error) {
	aside := path + ".damaged"
	if err := os.Rename(path, aside); err != nil {
		appLog("%s is damaged (%v) and could not be set aside: %v", filepath.Base(path), why, err)
		return
	}
	appLog("%s is damaged (%v); kept as %s and started again", filepath.Base(path), why, filepath.Base(aside))
}

func cut(s string, n int) string {
	r := []rune(stripControl(s))
	if len(r) > n {
		r = r[:n]
	}
	return string(r)
}

// Problem says in a few words what is wrong on a live connection, or "" when nothing is.
func Problem(s *core.Status) string {
	switch {
	case s == nil:
		return ""
	case strings.EqualFold(s.Health.State, "down"):
		return ""
	case len(s.Missing) > 0:
		return "Some parts could not be read"
	}
	return ""
}

// AboutText names both versions.
func AboutText(s *core.Status) string {
	server := "unknown"
	if s != nil && s.Version != "" {
		server = cut(s.Version, 40)
	}
	text := brand.This.Full + " " + core.Version + "\n" + brand.This.Name + " server " + server
	if brand.This.Support != "" {
		text += "\n" + brand.This.Support
	}
	return text + "\n\n" + payload.Copyright() + "\nThe VPN uses WireGuard.\n\nShow the licence and those of the parts it uses?"
}

// withOwnExit is the status with the exit node this PC connects to by itself: the server does not route that one.
func withOwnExit(s *core.Status, vpn *wire.Status) *core.Status {
	if s == nil || vpn == nil || vpn.Exit == "" && !vpn.Waiting {
		return s
	}
	out := *s
	if out.Me.Exit = vpn.Exit; vpn.Waiting {
		out.Me.Exit = "Not known yet"
	}
	return &out
}

// whereTo is what the server's answer says to a PC that does not know where its internet goes: the exit node to
// connect to by itself, or "" for out through the server, because that was chosen or only the server reaches that exit.
func whereTo(s *core.Status, err error) (string, error) {
	switch {
	case core.OldServer(err): // from before a PC could go anywhere by itself
		return "", nil
	case err != nil:
		return "", err
	case !s.Me.CanSetExit: // the exit nodes could not be read, or this is no device of that server
		return "", errors.New("Your server could not say where the internet of this PC goes out.")
	case s.Me.DirectExit != "":
		return s.Me.DirectExit, nil
	case slices.Contains(s.Me.Direct, s.Me.Exit):
		return s.Me.Exit, nil
	}
	return "", nil
}

// exitToMake is the exit node this PC should connect to by itself now: one that stopped answering or was just chosen,
// one the server still carries although it need not, or one for which the server carries nothing of this PC any
// more. "" when there is nothing to do.
func exitToMake(s *core.Status, live bool, vpn *wire.Status) string {
	if vpn == nil || vpn.Phase != "active" || !vpn.Want {
		return ""
	}
	if live && s != nil && s.Me.Exit != "" && slices.Contains(s.Me.Direct, s.Me.Exit) {
		return s.Me.Exit
	}
	if live && s != nil && vpn.Exit == "" {
		return s.Me.DirectExit
	}
	if vpn.ExitLost {
		return vpn.Exit
	}
	return ""
}

// ExitChoice is one line of the Exit node submenu. Name "" means none.
type ExitChoice struct {
	Text    string
	Name    string
	Current bool
}

// ExitChoices are the lines of the Exit node submenu, and why they are greyed ("" when they
// are not). The tick is only ever on what the server said.
func ExitChoices(s *core.Status, live bool) (choices []ExitChoice, why string) {
	if s == nil {
		return nil, "Not connected"
	}
	names := s.Me.Choices[:min(len(s.Me.Choices), 50)]
	for _, name := range append([]string{""}, names...) {
		text := name
		if name == "" {
			text = "Your server"
		}
		current := name == s.Me.Exit
		if current {
			text = "✓ " + text
		}
		choices = append(choices, ExitChoice{Text: MenuText(text), Name: name, Current: current})
	}
	return choices, core.ExitWhy(s, live)
}

// ExitNewConfig is said when the choice does nothing until the VPN config is loaded again.
var ExitNewConfig = "The exit node is saved, but it does nothing yet: so far this PC sends only VPN traffic. " +
	"Load this PC's VPN config again.\n\nOpen " + brand.This.Name + " now?"
