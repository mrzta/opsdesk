package ui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"wintray/brand"
	"wintray/internal/core"
)

func TestMenuTextCleaning(t *testing.T) {
	if got := MenuText(" A\x00B\tC\nD & E "); got != " ABCD && E " {
		t.Fatalf("MenuText = %q", got)
	}
	long := strings.Repeat("x", 100)
	got := MenuText(long)
	runes := []rune(got)
	if len(runes) != maxMenuRunes || runes[len(runes)-1] != '…' {
		t.Fatalf("long MenuText length = %d, tail = %q", len(runes), runes[len(runes)-1])
	}
	if strings.ContainsAny(got, "\x00\t\n") {
		t.Fatalf("control survived: %q", got)
	}
}

func TestCopyUTF16(t *testing.T) {
	dst := make([]uint16, 4)
	for i := range dst {
		dst[i] = 0xFFFF
	}
	CopyUTF16(dst, "hi")
	if dst[0] != 'h' || dst[1] != 'i' || dst[2] != 0 || dst[3] != 0 {
		t.Fatalf("short copy = %v", dst)
	}
	long := []uint16{0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF}
	CopyUTF16(long, "abcdef")
	if long[0] != 'a' || long[1] != 'b' || long[2] != 'c' || long[3] != 0 {
		t.Fatalf("truncated copy = %v", long)
	}
	// A surrogate pair must not be cut in half.
	dst = make([]uint16, 3)
	CopyUTF16(dst, "a\U0001F600")
	if dst[0] != 'a' || dst[1] != 0 || dst[2] != 0 {
		t.Fatalf("surrogate boundary = %v", dst)
	}
	decoded := utf16.Decode(dst[:1])
	if string(decoded) != "a" {
		t.Fatalf("decoded = %q", string(decoded))
	}
	dst = make([]uint16, 8)
	CopyUTF16(dst, "\x00")
	if dst[0] != 0 {
		t.Fatalf("NUL not dropped: %v", dst)
	}
	if UTF16Text([]uint16{'a', 0, 'b'}) != "a" {
		t.Fatal("UTF16Text did not stop at NUL")
	}
}

func TestNotificationGrouping(t *testing.T) {
	checkNotificationOnce(t)
	if _, ok := NotificationFor(nil); ok {
		t.Fatal("no alerts made a notification")
	}
	a := core.Alert{ID: "a", Title: "Disk\x00 & CPU", Subject: "Slow", URL: "/app/disk"}
	n, ok := NotificationFor([]core.Alert{a})
	if !ok || n.Path != "/app/disk" || n.Title != "Disk & CPU" || n.Body != "Slow" {
		t.Fatalf("one alert = %+v", n)
	}
	two, _ := NotificationFor([]core.Alert{a, {ID: "b"}})
	if two.Path != "/app" || two.Title != "2 things need you" || strings.Count(two.Body, "\n") != 1 {
		t.Fatalf("two alerts = %+v", two)
	}
	four, _ := NotificationFor([]core.Alert{a, {ID: "b"}, {ID: "c"}, {ID: "d"}})
	if four.Path != "/app" || four.Title != "4 things need you" || !strings.HasSuffix(four.Body, "\nand 1 more") {
		t.Fatalf("four alerts = %+v", four)
	}
	if title, body := FinishedNote("immich updated", false); title != "Finished" || body != "immich updated" {
		t.Fatalf("finished = %q %q", title, body)
	}
	checkOutage(t)
}

// checkOutage: one word when the VPN drops, one when it blocks, one when it is back; none for a
// short gap, sleep, Disconnect, or a VPN that never worked.
func checkOutage(t *testing.T) {
	t.Helper()
	var o outage
	at := time.Unix(1000, 0)
	for i, s := range []struct {
		after                       int
		wanted, connected, blocking bool
		want                        outageNews
	}{
		{0, true, false, false, outageNothing}, {40, true, false, false, outageNothing}, // never worked
		{5, true, true, false, outageNothing}, {5, true, false, false, outageNothing},
		{15, true, false, false, outageNothing}, {5, true, true, false, outageNothing}, // a short gap
		{5, true, false, false, outageNothing}, {3600, true, false, false, outageNothing}, // slept
		{15, true, false, false, outageNothing}, {15, true, false, false, outageDropped},
		{5, true, false, false, outageNothing}, {5, true, false, true, outageBlocked},
		{5, true, false, true, outageNothing}, {5, true, true, false, outageBack}, {5, true, true, false, outageNothing},
		{5, true, false, true, outageNothing}, {15, true, false, true, outageNothing}, {15, true, false, true, outageBlocked},
		{5, false, false, false, outageOver}, {5, false, false, false, outageNothing}, // Disconnect
	} {
		at = at.Add(time.Duration(s.after) * time.Second)
		if got := o.look(at, s.wanted, s.connected, s.blocking); got != s.want {
			t.Fatalf("step %d = %v, want %v", i, got, s.want)
		}
	}
}

// checkNotificationOnce: the tray and the full app's page tell of an alert once between them,
// and a click names a place the app can open.
func checkNotificationOnce(t *testing.T) {
	now := time.Unix(1000, 0)
	var told announced
	a, b := core.Alert{ID: "a"}, core.Alert{ID: "b"}
	if _, id, ids, ok := told.trayNote([]core.Alert{a}, now); !ok || id != "a" || len(ids) != 1 {
		t.Fatalf("first note = %q %v %v", id, ids, ok)
	}
	told.mark(now, "a") // the page said it
	if _, id, _, ok := told.trayNote([]core.Alert{a, b}, now); !ok || id != "b" || !told.told("a", now) {
		t.Fatalf("only the new one = %q %v", id, ok)
	}
	told.prune(nil, now.Add(time.Second)) // the tray has not listed it yet
	if !told.told("a", now) {
		t.Fatal("forgotten before the tray saw it")
	}
	told.prune([]core.Alert{a}, now)
	if over := told.prune(nil, now); len(over) != 1 || over[0] != "a" || told.told("a", now) {
		t.Fatal("a closed alert that comes back must be news")
	}
	told.mark(now, manyAlerts)
	if over := told.prune([]core.Alert{b}, now.Add(time.Hour)); len(over) != 0 {
		t.Fatalf("the note about several went while one is open: %v", over)
	}
	four := []core.Alert{{ID: "c"}, {ID: "d"}, {ID: "e"}, {ID: "f"}}
	if _, _, _, ok := told.trayNote(four, now); ok {
		t.Fatal("several were just told")
	}
	if _, _, _, ok := told.trayNote(four, now.Add(manyWindow)); !ok {
		t.Fatal("a later group was lost")
	}
	few := announced{}
	_, id, ids, _ := few.trayNote(four[:2], now)
	few.mark(now, ids...)
	few.grouped(id)
	larger := []core.Alert{{ID: "g"}, {ID: "h"}, {ID: "i"}, {ID: "j"}}
	if _, _, _, ok := few.trayNote(larger, now); !ok || len(few.prune(nil, now.Add(unseenLimit))) != 3 {
		t.Fatal("a note about two must go with them and not hold back a larger group")
	}
	for path, place := range map[string]string{
		"/app": "#/", "/app/devices/web-1": "#/m/web-1", "/app/devices/host-3/health": "#/m/host-3",
		"/app/updates?server=db": "#/m/db", "/app/security": "#/", "/app/devices/a%20b": "#/", "": "#/",
	} {
		if got := PlaceFor(path); got != place {
			t.Fatalf("PlaceFor(%q) = %q, want %q", path, got, place)
		}
	}
	if PathFor("#/m/web-1") != "/app/devices/web-1" || PathFor("#/") != "/app" {
		t.Fatal("PathFor")
	}
	dir := t.TempDir()
	for _, name := range []string{"settings.json", "browser"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(forgetDeskSettings(dir), removeDir(filepath.Join(dir, "browser"), 1, 0)); err != nil {
		t.Fatal(err)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Fatalf("left after forgetting: %v %v", left, err)
	}
}

func TestTrayStateFor(t *testing.T) {
	ok := &core.Status{ServerName: "srv\t1", Health: core.Health{State: "ok", Label: "All good"}}
	cases := []struct {
		u    core.Update
		icon string
		tip  string
	}{
		{core.Update{Link: core.Live, Status: ok}, "healthy", brand.This.Name + " - srv1: All good"},
		{core.Update{Link: core.Live, Status: &core.Status{ServerName: "s", Health: core.Health{State: "warn"}}}, "warning", brand.This.Name + " - s: Status unknown"},
		{core.Update{Link: core.Live, Status: &core.Status{Health: core.Health{State: "down"}}}, "critical", brand.This.Name + " - unknown: Status unknown"},
		{core.Update{Link: core.Offline}, "unknown", brand.This.Name + ": Offline"},
		{core.Update{Link: core.Refused}, "unknown", brand.This.Name + ": Token refused"},
		{core.Update{Link: core.BadCert}, "unknown", brand.This.Name + ": Certificate not trusted"},
		{core.Update{Link: core.Connecting}, "unknown", brand.This.Name + ": Connecting"},
	}
	for _, tc := range cases {
		got := TrayStateFor(tc.u, nil)
		if got.Icon != tc.icon || got.Tip != tc.tip {
			t.Fatalf("TrayStateFor(%+v) = %+v, want %s %q", tc.u, got, tc.icon, tc.tip)
		}
	}
}

func TestAlertMenu(t *testing.T) {
	lines, shown, more, unknown := AlertMenu(nil, true, 8)
	if !unknown || len(lines) != 1 || lines[0] != "Open alerts: unknown" || shown != nil || more != 0 {
		t.Fatalf("unknown alerts = %v %v %d %v", lines, shown, more, unknown)
	}
	alerts := []core.Alert{{ID: "1", Title: "One & two"}, {ID: "2", Subject: "Two"}, {ID: "3"}}
	lines, shown, more, unknown = AlertMenu(alerts, false, 2)
	if unknown || len(lines) != 2 || len(shown) != 2 || more != 1 {
		t.Fatalf("limited alerts = %v %v %d %v", lines, shown, more, unknown)
	}
	if lines[0] != "One && two" || lines[1] != "Two" {
		t.Fatalf("alert lines = %v", lines)
	}
	lines, _, _, _ = AlertMenu(alerts, false, 8)
	if len(lines) != 3 || lines[2] != "Alert" {
		t.Fatalf("fallback alert line = %v", lines)
	}
}

func TestDeviceMenuSortedOnline(t *testing.T) {
	st := &core.Status{Devices: []core.Device{
		{ID: "1", Name: "Zeta", Online: false},
		{ID: "2", Name: "alpha", Online: true},
		{ID: "3", Name: "Mid&", Online: false},
		{ID: "4", Name: "", Online: true},
	}}
	summary, lines := DeviceMenu(st)
	if summary != "Devices: 2 of 4 online" {
		t.Fatalf("summary = %q", summary)
	}
	want := []string{"alpha — online", "Mid&& — offline", "unknown — online", "Zeta — offline"}
	if strings.Join(lines, "|") != strings.Join(want, "|") {
		t.Fatalf("device lines = %q, want %q", lines, want)
	}
	_, lines = DeviceMenu(&core.Status{Missing: []string{"devices"}})
	if len(lines) != 1 || lines[0] != "unknown" {
		t.Fatalf("missing devices = %v", lines)
	}
}

func TestExitMenuKeyedByName(t *testing.T) {
	st := &core.Status{
		Devices: []core.Device{{ID: "id-1", Name: "Laptop"}},
		Exits:   core.Exits{Devices: map[string]string{"Laptop": "Office", "id-1": "Ignored"}},
	}
	lines := ExitMenu(st)
	if len(lines) != 2 {
		t.Fatalf("exit lines = %v", lines)
	}
	// Sorted by device name; keys are names, not IDs.
	if lines[0] != "Exit node: id-1 through Ignored" || lines[1] != "Exit node: Laptop through Office" {
		t.Fatalf("exit lines = %v", lines)
	}
	if got := ExitMenu(&core.Status{Missing: []string{"exits"}}); len(got) != 1 || got[0] != "Exit node: unknown" {
		t.Fatalf("missing exits = %v", got)
	}
}

func TestMenuLabelsAndPrompt(t *testing.T) {
	if StartupLabel(true) != "✓ Start with Windows" || StartupLabel(false) != "Start with Windows" {
		t.Fatalf("startup labels: %q / %q", StartupLabel(true), StartupLabel(false))
	}
	prompt := CertPrompt("https://srv\x00.example", "AA:BB")
	if !strings.Contains(prompt, "AA:BB") || !strings.Contains(prompt, "browser") || !strings.Contains(prompt, "Only say yes") {
		t.Fatalf("cert prompt = %q", prompt)
	}
	st := &core.Status{ServerName: "srv", Health: core.Health{Label: "OK"}}
	line := StatusLine(core.Update{Link: core.Offline, Status: st, At: time.Date(2026, 1, 2, 15, 4, 0, 0, time.UTC)}, nil)
	if !strings.Contains(line, "Offline") || !strings.Contains(line, "15:04") {
		t.Fatalf("offline status line = %q", line)
	}
}

func TestSelectIconImage(t *testing.T) {
	raw, err := os.ReadFile("icons/healthy.ico")
	if err != nil {
		t.Fatal(err)
	}
	data, w, h, ok := SelectIconImage(raw, 16)
	if !ok || w != 16 || h != 16 || len(data) == 0 {
		t.Fatalf("select 16 = %v %dx%d len %d", ok, w, h, len(data))
	}
	if _, _, _, ok := SelectIconImage([]byte{1, 2, 3}, 16); ok {
		t.Fatal("bad icon accepted")
	}
}

func TestUpdateAnswer(t *testing.T) {
	if InstallWait(false, false, false, false, false) != "" || InstallWait(false, false, false, true, true) == "" {
		t.Fatal("InstallWait")
	}
	if InUse(true, true, 0) || !InUse(false, true, time.Hour) || !InUse(false, false, time.Minute) || InUse(false, false, time.Hour) {
		t.Fatal("InUse")
	}
	for _, c := range []struct {
		row               VersionRow
		state, next, text string
	}{
		{VersionRow{Staged: "2", Next: "2"}, "ready", "2", ""},
		{VersionRow{Staged: "2", Waiting: "Waits."}, "waiting", "2", "Waits."},
		{VersionRow{Next: "2", Said: "Could not check."}, "error", "2", "Could not check."},
		{VersionRow{Next: "2", Said: "Version 2 is available."}, "ready", "2", "Version 2 is available."},
		{VersionRow{Said: "Up to date. 1 is the newest version."}, "latest", "", ""},
	} {
		if state, next, text := c.row.State(); state != c.state || next != c.next || text != c.text {
			t.Fatalf("%+v: %q %q %q", c.row, state, next, text)
		}
	}
	newer := func(v string) bool { return v == "1.4.0" }
	for want, st := range map[string]*core.Status{
		"Up to date. 1.3.2 is the newest version.": {Tray: &core.Release{Version: "1.3.2"}},
		"Version 1.4.0 is available.":              {Tray: &core.Release{Version: "1.4.0"}},
		"Try again later.":                         {Tray: &core.Release{Version: "1.4.0"}, TrayError: "Try again later."},
	} {
		if got := UpdateAnswer(st, nil, "1.3.2", newer); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if got := UpdateAnswer(nil, errors.New("no route"), "1.3.2", newer); got != "Could not check: no route." {
		t.Error(got)
	}
}
