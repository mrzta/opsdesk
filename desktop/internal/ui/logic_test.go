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
	"wintray/internal/vpn/wire"
	"wintray/internal/window"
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

func TestNotifications(t *testing.T) {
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

func TestPlacesAndForgetting(t *testing.T) {
	if PlaceFor("#/pc") != "#/pc" || PlaceFor("") != "#/" || PlaceFor("/app/devices/x") != "#/" {
		t.Fatal("PlaceFor")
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
	name := brand.This.Name + " VPN: "
	guarded := &wire.Protection{DNS: true, DNSHeld: true, Servers: []string{"10.8.0.1"}}
	for tip, c := range map[string]struct {
		vpn  *wire.Status
		icon string
	}{
		"VPN off: websites see your home address":       {&wire.Status{Phase: "active", Protection: guarded}, "unknown"},
		name + "Not set up":                             {nil, "unknown"},
		name + "Protected":                              {&wire.Status{Phase: "active", Want: true, Connected: true, Protection: guarded}, "healthy"},
		name + "Connected, but names are not protected": {&wire.Status{Phase: "active", Want: true, Connected: true, Protection: &wire.Protection{}}, "warning"},
		name + "Connecting to PIA...":                   {&wire.Status{Phase: "active", Want: true, Exit: "PIA", Protection: guarded}, "warning"},
		name + "Windows refused the rules":              {&wire.Status{Phase: "active", Want: true, Protection: &wire.Protection{Problem: "x"}}, "critical"},
	} {
		// The server is in reach and well all the time: that says nothing about the VPN.
		in := window.Input{VPN: c.vpn, Update: core.Update{Link: core.Live}, Status: &core.Status{Health: core.Health{State: "ok"}}}
		if got := TrayStateFor(window.BuildView(in).VPN); got.Icon != c.icon || got.Tip != tip {
			t.Errorf("%+v, want %s %q", got, c.icon, tip)
		}
	}
}

func TestMenuLabelsAndPrompt(t *testing.T) {
	if StartupLabel(true) != "✓ Start with Windows" || StartupLabel(false) != "Start with Windows" {
		t.Fatalf("startup labels: %q / %q", StartupLabel(true), StartupLabel(false))
	}
	prompt := CertPrompt("https://srv\x00.example", "AA:BB")
	if !strings.Contains(prompt, "AA:BB") || !strings.Contains(prompt, "Did you reinstall the server? If not, stop") || strings.ContainsRune(prompt, 0) {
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
	if InstallWait(false, false, false) != "" || InstallWait(false, false, true) == "" {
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
