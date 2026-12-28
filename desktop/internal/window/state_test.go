package window

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/vpn/wire"
)

func baseInput() Input {
	return Input{
		PCName:   "OFFICE-PC",
		Settings: core.Settings{Address: "https://203.0.113.10:8090"},
		Update:   core.Update{Link: core.Live},
		Status: &core.Status{
			Version:    "1.2.2",
			ServerName: "office-pc",
			Health:     core.Health{State: "ok", Label: "Healthy"},
			Me: core.Me{
				Device: "office-pc", Scope: "manage", CanSetExit: true, Exit: "Home",
				Choices: []string{"Home", "uk", "us"},
			},
		},
		VPN: &wire.Status{
			Phase: "active", Want: true, Connected: true, Handshake: 1000, Rx: 1 << 30, Tx: 1 << 20,
			Protection: &wire.Protection{DNS: true, DNSHeld: true, IPv6Held: true, Servers: []string{"203.0.113.53"}},
		},
		VPNInstalled:   true,
		Payload:        true,
		HasToken:       true,
		ConnectedSince: 9000,
		Now:            9000 + 2*3600 + 14*60,
		StartupEnabled: true,
	}
}

func TestRemoveWireGuardOnlyWhileItIsThere(t *testing.T) {
	in := baseInput()
	in.VPN.Old = "office"
	if BuildView(in).Once != nil {
		t.Fatal("offers to remove a WireGuard that is gone")
	}
	in.WireGuard = true
	if o := BuildView(in).Once; o == nil || o.Action != "remove_wireguard" {
		t.Fatalf("got %+v", o)
	}
}

func TestAppVersion(t *testing.T) {
	in := baseInput()
	in.AppUpdate = AppUpdate{Checking: true}
	if a := BuildView(in).App; !a.Checking || a.Busy || !strings.HasPrefix(a.Text, "Checking") {
		t.Fatalf("checking: %+v", a)
	}
	in.AppUpdate = AppUpdate{NewerVersion: "9.0.0", Said: "Version 9.0.0 is available."}
	if a := BuildView(in).App; a.Newer != "9.0.0" || a.Text != "Version 9.0.0 is available." {
		t.Fatalf("found: %+v", a)
	}
	in.AppUpdate = AppUpdate{NewerVersion: "9.0.0", Downloading: true}
	if a := BuildView(in).App; !a.Busy || a.Text != "Downloading version 9.0.0..." {
		t.Fatalf("downloading: %+v", a)
	}
}

func TestBuildViewStates(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(*Input)
		state  string
		title  string
		notice string
	}{
		{"connected", func(*Input) {}, "connected", "Protected", ""},
		{"off", func(in *Input) { in.VPN.Want = false; in.VPN.Connected = false }, "off", "Not protected", ""},
		{"blocked", func(in *Input) {
			in.VPN.Connected = false
			in.VPN.Protection.Kill = true
			in.VPN.Protection.KillHeld = true
			in.VPN.Protection.Blocking = true
		}, "blocked", "Internet blocked until the VPN is back", ""},
		{"connecting", func(in *Input) { in.VPN.Connected = false }, "connecting", "Connecting...", ""},
		{"reconnecting", func(in *Input) { in.VPN.Phase = "restoring" }, "reconnecting", "Reconnecting...", ""},
		{"setting_up", func(in *Input) { in.VPN.Phase = "testing"; in.VPN.Want = false }, "setting_up", "Setting up the VPN...", ""},
		{"off_undecided", func(in *Input) {
			in.VPN.Phase, in.VPN.Want, in.VPN.Server = "undecided", false, "vpn.example.com:51820"
		}, "off", "Not protected", ""},
		{"noserver", func(in *Input) { in.HasToken = false; in.Settings.Address = ""; in.VPN = nil }, "noserver", "Not set up", ""},
		{"forgotten", func(in *Input) { in.HasToken = false; in.Settings.Address = "" }, "connected", "Protected", "Not connected to OpsDesk"},
		{"not_setup", func(in *Input) { in.VPN = nil }, "not_setup", "Not set up", ""},
		{"refused", func(in *Input) { in.Update.Link = core.Refused }, "connected", "Protected", "Token refused"},
		{"cert_changed", func(in *Input) { in.Update.Link = core.BadCert }, "connected", "Protected", "Certificate changed"},
		{"dns_lost", func(in *Input) { in.VPN.Protection.Servers = nil }, "dns_lost", "DNS server missing", ""},
		{"rules_refused", func(in *Input) { in.VPN.Protection.Problem = "access denied" }, "rules_refused", "Windows refused the rules", "Windows refused the rules"},
		{"checking_leaks", func(in *Input) { in.CheckingLeaks = true }, "checking_leaks", "Protected", ""},
		{"app_update_installing", func(in *Input) { in.AppUpdate.Installing = true }, "app_update_installing", "Protected", "Installing the " + brand.This.Name + " app"},
		{"offline", func(in *Input) { in.Update.Link = core.Offline }, "connected", "Protected", "Exit nodes not available"},
		{"offline said once", func(in *Input) { in.Update.Link = core.Offline; in.ServerLine = "Not answering." }, "connected", "Protected", ""},
		{"other_exit", func(in *Input) { in.Status.Me.Exit = "uk" }, "connected", "Protected", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := baseInput()
			tc.setup(&in)
			v := BuildView(in)
			if v.State != tc.state {
				t.Fatalf("state = %q, want %q", v.State, tc.state)
			}
			if v.VPN.Title != tc.title {
				t.Fatalf("title = %q, want %q", v.VPN.Title, tc.title)
			}
			if tc.name == "offline said once" && len(v.Notices) > 0 {
				t.Fatalf("unexpected notices %+v", v.Notices)
			}
			if tc.notice != "" {
				found := false
				for _, n := range v.Notices {
					if strings.Contains(n.Title, tc.notice) {
						found = true
					}
				}
				if !found {
					t.Fatalf("notice %q not found in %+v", tc.notice, v.Notices)
				}
			}
			if tc.name == "other_exit" {
				if !strings.Contains(v.VPN.Internet, "uk") || v.VPN.InternetSub != "Leaves from the exit node" {
					t.Fatalf("exit facts = %q / %q", v.VPN.Internet, v.VPN.InternetSub)
				}
			}
			if tc.name == "connected" {
				if v.VPN.Line != "Connected for 2 h 14 min" {
					t.Fatalf("connected line = %q", v.VPN.Line)
				}
				if v.Prot.Summary != "DNS leak protection on · Kill switch off" {
					t.Fatalf("protection summary = %q", v.Prot.Summary)
				}
			}
			if _, err := json.Marshal(v); err != nil {
				t.Fatalf("view is not JSON: %v", err)
			}
		})
	}
}

// A PC with only a WireGuard file: no token and no sign-in, and still its own button and exit nodes.
func TestDeviceWithoutToken(t *testing.T) {
	in := baseInput()
	in.HasToken, in.Device = false, true
	v := BuildView(in)
	if v.VPN.PrimaryAction != "disconnect" || !v.Exits.CanSet || len(v.Exits.Options) != 4 || len(v.Notices) != 0 {
		t.Fatalf("connected: %+v %+v %+v", v.VPN, v.Exits, v.Notices)
	}
	// Off, the server cannot be reached: the button works, the exit in use is still named, and nothing complains.
	in.VPN.Want, in.VPN.Connected, in.Update.Link = false, false, core.Offline
	v = BuildView(in)
	if v.VPN.PrimaryAction != "connect" || v.Exits.CanSet || v.Exits.Current != "Home" || v.Exits.Why == "" || len(v.Notices) != 0 {
		t.Fatalf("off: %+v %+v %+v", v.VPN, v.Exits, v.Notices)
	}
	// A certificate or token problem never takes the button away.
	for _, link := range []core.Link{core.BadCert, core.Refused} {
		in.Update.Link = link
		if v = BuildView(in); v.VPN.PrimaryAction != "connect" {
			t.Fatalf("link %v: %+v", link, v.VPN)
		}
	}
	in.Status = nil
	if v = BuildView(in); v.VPN.PrimaryAction != "connect" || v.Exits.Why == "" {
		t.Fatalf("never seen the server: %+v %+v", v.VPN, v.Exits)
	}
}

func TestLeaksAndSettings(t *testing.T) {
	in := baseInput()
	if got := BuildView(in).PC; got != "OFFICE-PC" {
		t.Fatalf("PC name = %q, want this computer name", got)
	}
	in.Status.ServerName = "homeserver"
	if got := BuildView(in).PC; got != "OFFICE-PC" {
		t.Fatalf("PC name follows server name: %q", got)
	}
	in.PCName = ""
	if got := BuildView(in).PC; got != "This PC" {
		t.Fatalf("empty PC name = %q, want This PC", got)
	}
	in.PCName = "OFFICE-PC"
	in.Leaks = LeakInfo{Checked: true, At: in.Now, Line: "No leak found. Windows asks your server.", DNS: "203.0.113.53", DNSBlocked: true, IPv6Blocked: true}
	v := BuildView(in)
	if v.Leaks.Tone != "ok" || v.Leaks.Title != "No leak found" || v.Leaks.IPv6 != "Blocked" {
		t.Fatalf("leaks = %+v", v.Leaks)
	}
	if v.Setting.AppVersion == "" || v.Setting.Address == "" {
		t.Fatalf("settings = %+v", v.Setting)
	}
	if len(v.Exits.Options) != 4 || !v.Exits.CanSet {
		t.Fatalf("exits = %+v", v.Exits)
	}
	if v.Prot.DNSHeld != true || v.Prot.DNSLabel != "On" {
		t.Fatalf("protection = %+v", v.Prot)
	}
}

func TestHostileServerText(t *testing.T) {
	in := baseInput()
	long := strings.Repeat("A", 5000)
	in.Status.ServerName = "bad\x00\x1b[31m\r\n" + long
	in.Status.Health.Label = "x\x00y\nz"
	in.Status.Me.Choices = []string{long}
	in.VPN.Message = "\x00\x01" + long
	in.VPN.Protection.Problem = "\x00" + long
	v := BuildView(in)
	if strings.ContainsAny(v.Server.Name, "\x00\x1b\r\n") || len([]rune(v.Server.Name)) > maxTitle {
		t.Fatalf("server name not cleaned: %q", v.Server.Name)
	}
	if strings.ContainsAny(v.VPN.Line, "\x00\x1b\r\n") || len([]rune(v.VPN.Line)) > maxTitle+10 {
		t.Fatalf("vpn line not cleaned: %q", v.VPN.Line)
	}
	for _, ex := range v.Exits.Options {
		if len([]rune(ex.Label)) > 80 || strings.ContainsAny(ex.Label, "\x00\x1b") {
			t.Fatalf("exit not cleaned: %+v", ex)
		}
	}
	if len([]rune(v.Leaks.Line)) > maxText || len([]rune(v.Prot.Problem)) > maxText {
		t.Fatalf("long text not cut")
	}
}

func TestNoTokenOrKeyInJSON(t *testing.T) {
	for _, name := range []string{"Token", "Key", "PrivateKey", "Config", "PresharedKey"} {
		if _, ok := reflect.TypeOf(Input{}).FieldByName(name); ok {
			t.Fatalf("Input has a %s field", name)
		}
	}
	in := baseInput()
	v := BuildView(in)
	b, _ := json.Marshal(v)
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	bad := map[string]bool{"token": true, "key": true, "private_key": true, "privatekey": true,
		"config": true, "preshared_key": true, "vault": true}
	var walk func(any)
	walk = func(x any) {
		switch m := x.(type) {
		case map[string]any:
			for k, child := range m {
				if bad[strings.ToLower(k)] {
					t.Fatalf("view JSON has a %q field", k)
				}
				walk(child)
			}
		case []any:
			for _, child := range m {
				walk(child)
			}
		}
	}
	walk(raw)
}
