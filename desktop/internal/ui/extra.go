package ui

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"wintray/brand"
	"wintray/internal/agent"
	"wintray/internal/core"
	"wintray/internal/payload"
)

const (
	maxRecent      = 10
	maxRecentBytes = 64 << 10
)

// RecentAlert is one notification that was new at some point.
type RecentAlert struct {
	Title string `json:"title"`
	Path  string `json:"path"`
	At    int64  `json:"at"`
}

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
		(&agent.Log{Path: filepath.Join(dir, "update.log")}).Printf(format, a...)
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

// LoadRecent reads the saved list. A missing, oversized or damaged file is an empty list; a
// damaged one is set aside.
func LoadRecent(path string) []RecentAlert {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRecentBytes+1))
	f.Close()
	if err != nil {
		return nil
	}
	if len(data) > maxRecentBytes {
		setAside(path, errors.New("too large"))
		return nil
	}
	var list []RecentAlert
	if err := json.Unmarshal(data, &list); err != nil {
		setAside(path, err)
		return nil
	}
	return list[:min(len(list), maxRecent)]
}

// AddRecent puts the fresh alerts first and keeps the last ten.
func AddRecent(list []RecentAlert, fresh []core.Alert, now time.Time) []RecentAlert {
	var add []RecentAlert
	for _, a := range fresh {
		title := a.Title
		if title == "" {
			title = a.Subject
		}
		if title == "" {
			title = "Alert"
		}
		path := a.URL
		if path == "" || len(path) > 500 {
			path = "/app"
		}
		add = append(add, RecentAlert{Title: cut(title, 100), Path: path, At: now.Unix()})
	}
	out := append(add, list...)
	return out[:min(len(out), maxRecent)]
}

// SaveRecent writes the list. It is a convenience: a failure is not worth a message, only a line
// in the log.
func SaveRecent(path string, list []RecentAlert) {
	data, err := json.Marshal(list)
	if err != nil || path == "" {
		return
	}
	if err := writeFile(path, data); err != nil {
		appLog("recent alerts not saved: %v", err)
	}
}

// MuteUntil is one hour from now, or 8 in the morning of the next day.
func MuteUntil(now time.Time, tomorrow bool) time.Time {
	if !tomorrow {
		return now.Add(time.Hour)
	}
	return time.Date(now.Year(), now.Month(), now.Day()+1, 8, 0, 0, 0, now.Location())
}

// Muted reports whether alert notifications are off. A time absurdly far ahead is ignored.
func Muted(until int64, now time.Time) bool {
	return until > now.Unix() && until-now.Unix() <= 48*3600
}

// Problem says in a few words what is wrong on a live connection, or "" when nothing is.
func Problem(s *core.Status) string {
	switch {
	case s == nil:
		return ""
	case strings.EqualFold(s.Health.State, "down"):
		return ""
	case len(s.Alerts) == 1:
		return "1 alert"
	case len(s.Alerts) > 1:
		return fmt.Sprintf("%d alerts", len(s.Alerts))
	case len(s.Missing) > 0:
		return "Some parts could not be read"
	}
	return ""
}

// DeviceItem is one line of the Devices submenu and the page it opens.
type DeviceItem struct {
	Text string
	Path string
}

// DevicePath is the device's page on the server.
func DevicePath(d core.Device) string {
	id := d.ID
	if id == "" {
		id = d.Name
	}
	if id == "" {
		return "/app/devices"
	}
	return "/app/devices/" + url.PathEscape(id)
}

// DeviceItems are the sorted devices, 100 at most.
func DeviceItems(s *core.Status) []DeviceItem {
	if s == nil || containsMissing(s.Missing, "devices") {
		return nil
	}
	list := append([]core.Device(nil), s.Devices...)
	sort.SliceStable(list, func(i, j int) bool { return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name) })
	var out []DeviceItem
	for _, d := range list[:min(len(list), 100)] {
		name, state := d.Name, "offline"
		if name == "" {
			name = "unknown"
		}
		if d.Online {
			state = "online"
		}
		out = append(out, DeviceItem{Text: MenuText(name + " — " + state), Path: DevicePath(d)})
	}
	return out
}

// ThisPC is the page of the device this token was made for, or "" when the server did not say.
func ThisPC(s *core.Status) string {
	if s == nil || s.Me.Device == "" {
		return ""
	}
	for _, d := range s.Devices {
		if d.Name == s.Me.Device {
			return DevicePath(d)
		}
	}
	return DevicePath(core.Device{Name: s.Me.Device})
}

var manageLabel = "Let " + brand.This.Name + " manage this PC..."

// ManageItem is the switch's menu line: ticked when on, greyed with the reason when the
// token may not manage. It can always be switched off.
func ManageItem(on bool, s *core.Status) (label string, enabled bool) {
	switch {
	case on:
		return "✓ " + manageLabel, true
	case s == nil:
		return manageLabel + " (not connected)", false
	case s.Me.Scope != "manage":
		return manageLabel + ` (needs a "manage" token)`, false
	}
	return manageLabel, true
}

// ManagePrompt is the consent question. No is the default button at the call site.
func ManagePrompt(address string, elevated bool) string {
	text := "Let " + brand.This.Name + " manage this PC?\n\n" +
		"Whoever controls " + brand.This.Name + " at " + stripControl(address) + " can then control this PC: " +
		"read, change and delete your files, run any command in a terminal, lock it, restart it and shut it down.\n\n" +
		"It works while you are signed in. You can stop it here at any time."
	if elevated {
		text += "\n\nWARNING: this app is running as administrator, so " + brand.This.Name + " would have administrator rights too."
	}
	return text
}

// Activity is the menu's line about what the server is doing on this PC.
func Activity(s agent.State) string {
	var doing []string
	switch {
	case s.Terminals == 1:
		doing = append(doing, "a terminal is open")
	case s.Terminals > 1:
		doing = append(doing, fmt.Sprintf("%d terminals are open", s.Terminals))
	}
	if s.Changing > 0 {
		doing = append(doing, "files are being changed")
	}
	switch {
	case len(doing) > 0:
		return MenuText(brand.This.Name + ": " + strings.Join(doing, ", "))
	case s.Connected:
		return "Managed by " + brand.This.Name + ": connected"
	case s.Why != "":
		return MenuText("Managing, not connected: " + s.Why)
	}
	return "Managing: connecting"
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
			text = "None"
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
	"Load this PC's VPN config again.\n\nOpen this PC in " + brand.This.Name + " now?"
