package window

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/vpn/wire"
	"wintray/internal/winupd"
)

func baseInput() Input {
	return Input{
		PCName:   "OFFICE-PC",
		Settings: core.Settings{Address: "https://203.0.113.10:8090", Manage: true},
		Update:   core.Update{Link: core.Live},
		Status: &core.Status{
			Version:    "1.2.2",
			ServerName: "office-pc",
			Health:     core.Health{State: "ok", Label: "Healthy"},
			Me: core.Me{
				Device: "office-pc", Scope: "manage", CanSetExit: true, Exit: "Home",
				Choices: []string{"Home", "uk", "us"},
			},
			Devices: []core.Device{
				{ID: "office-pc", Name: "office-pc", Online: true, Tone: "ok", Label: "Healthy"},
				{ID: "mail", Name: "mail", Online: true, Tone: "warn", Label: "Warning"},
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

func TestAppUpdateCard(t *testing.T) {
	in := baseInput()
	in.AppUpdate = AppUpdate{Checking: true}
	if a := BuildView(in).Updates.App; !a.Checking || a.Busy || !strings.HasPrefix(a.Text, "Checking") {
		t.Fatalf("checking: %+v", a)
	}
	in.AppUpdate = AppUpdate{NewerVersion: "9.0.0", Said: "Version 9.0.0 is available."}
	if a := BuildView(in).Updates.App; a.Newer != "9.0.0" || a.Text != "Version 9.0.0 is available." {
		t.Fatalf("found: %+v", a)
	}
	in.AppUpdate = AppUpdate{NewerVersion: "9.0.0", Downloading: true}
	if a := BuildView(in).Updates.App; !a.Busy || a.Text != "Downloading version 9.0.0..." {
		t.Fatalf("downloading: %+v", a)
	}
	in.AppUpdate = AppUpdate{Downloading: true}
	in.Embedded = true
	in.Section = "pc"
	v := BuildView(in)
	if len(v.Notices) != 0 {
		t.Fatalf("embedded app-update notice = %+v", v.Notices)
	}
	if v.Section != "pc" {
		t.Fatalf("embedded section = %q, want pc", v.Section)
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
		{"restart_planned", func(in *Input) { in.PowerAt = in.Now + 60 }, "connected", "Protected", "Restart planned"},
		{"refused", func(in *Input) { in.Update.Link = core.Refused }, "refused", "Token refused", "Token refused"},
		{"cert_changed", func(in *Input) { in.Update.Link = core.BadCert }, "cert_changed", "Certificate changed", "Certificate changed"},
		{"dns_lost", func(in *Input) { in.VPN.Protection.Servers = nil }, "dns_lost", "DNS server missing", ""},
		{"rules_refused", func(in *Input) { in.VPN.Protection.Problem = "access denied" }, "rules_refused", "Windows refused the rules", "Windows refused the rules"},
		{"checking_leaks", func(in *Input) { in.CheckingLeaks = true }, "checking_leaks", "Protected", ""},
		{"app_update_installing", func(in *Input) { in.AppUpdate.Installing = true }, "app_update_installing", "Protected", "Installing the " + brand.This.Name + " app"},
		{"offline", func(in *Input) { in.Update.Link = core.Offline }, "connected", "Protected", "server not reachable"},
		{"offline said once", func(in *Input) { in.Update.Link = core.Offline; in.ServerLine = "Not answering." }, "connected", "Protected", ""},
		{"muted", func(in *Input) { in.Settings.MutedUntil = in.Now + 1800 }, "connected", "Protected", "Notifications muted"},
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
						if tc.name == "muted" && n.Action != "unmute" {
							t.Fatalf("muted notice action = %q, want unmute", n.Action)
						}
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

func TestUpdatesStates(t *testing.T) {
	in := baseInput()
	in.HaveUpdates = true
	in.Updates = winupd.Record{
		Checked: in.Now - 600, OK: true, Edition: "Windows 11 Pro", Build: "26100", Restart: true,
		ActiveHours: []int{8, 17},
		Waiting: []winupd.Waiting{
			{ID: "id-security", Title: "Security Update", KB: "KB5030001", Kind: "security", Size: 400 << 20, Downloaded: true, Since: in.Now - 7200},
			{ID: "id-driver", Title: "Wi-Fi driver", KB: "KB5030002", Kind: "driver", Size: 20 << 20},
			{ID: "id-feature", Title: "Windows 11 25H2", Kind: "feature"},
		},
		Recent: []winupd.Recent{{Title: "Installed security update", KB: "KB5030000", At: in.Now - 86400, OK: true}},
	}
	in.Progress = &winupd.Progress{State: "downloading", Done: 1, Total: 2}
	v := BuildView(in)
	u := v.Updates
	if !u.Available || !u.Restart || !u.CanInstall {
		t.Fatalf("updates view flags = %+v", u)
	}
	if u.System != "Windows 11 Pro (build 26100)" || u.ActiveHours == "" {
		t.Fatalf("system = %q hours = %q", u.System, u.ActiveHours)
	}
	if len(u.Waiting) != 3 {
		t.Fatalf("waiting = %d", len(u.Waiting))
	}
	if !u.Waiting[0].DefaultOn || u.Waiting[1].DefaultOn || u.Waiting[2].DefaultOn {
		t.Fatalf("default ticks = %+v", u.Waiting)
	}
	if u.Waiting[0].SizeText == "" || u.Waiting[0].SinceText == "unknown" {
		t.Fatalf("waiting text = %+v", u.Waiting[0])
	}
	if u.Progress == nil || !strings.Contains(u.Progress.Text, "Downloading 1 of 2") {
		t.Fatalf("progress = %+v", u.Progress)
	}
	if in.Updates.Waiting[0].Kind == "security" && !strings.Contains(u.Waiting[0].KindWord, "Security") {
		t.Fatalf("kind word = %q", u.Waiting[0].KindWord)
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
	if v.Setting.AppVersion == "" || v.Setting.Address == "" || !v.Setting.ManageAllowed || v.Setting.ThisPCPath != "/app/devices/office-pc" {
		t.Fatalf("settings = %+v", v.Setting)
	}
	if v.Setting.Scheme != "warm" {
		t.Fatalf("missing scheme = %q, want warm", v.Setting.Scheme)
	}
	in.Settings.Scheme = "neon"
	if got := BuildView(in).Setting.Scheme; got != "warm" {
		t.Fatalf("unknown scheme = %q, want warm", got)
	}
	in.Settings.Scheme = "slate"
	if got := BuildView(in).Setting.Scheme; got != "slate" {
		t.Fatalf("chosen scheme = %q, want slate", got)
	}
	if len(v.Devices) != 2 || len(v.Exits.Options) != 4 || !v.Exits.CanSet {
		t.Fatalf("devices/exits = %+v %+v", v.Devices, v.Exits)
	}
	if v.Prot.DNSHeld != true || v.Prot.DNSLabel != "On" {
		t.Fatalf("protection = %+v", v.Prot)
	}
}

func TestHostileServerText(t *testing.T) {
	// Said once: a repeated alert is one row, and a label that repeats the state is left out.
	once := baseInput()
	once.Status.Devices = []core.Device{{ID: "r", Name: "router", Online: true, Tone: "ok", Label: "Online"}, {ID: "u", Name: "uk", Online: true, Tone: "ok", Label: "Reporting"}}
	once.Recent = []RecentInput{{Title: "us is down", At: 300}, {Title: "mail is full", At: 200}, {Title: "us is down", At: 100}}
	seen := BuildView(once)
	if seen.Devices[0].State != "Online" || seen.Devices[1].State != "Online · Reporting" {
		t.Fatalf("states = %+v", seen.Devices)
	}
	if len(seen.Recent) != 2 || seen.Recent[0].Count != 2 || seen.Recent[0].At != 300 || seen.Recent[1].Count != 1 {
		t.Fatalf("recent = %+v", seen.Recent)
	}

	in := baseInput()
	long := strings.Repeat("A", 5000)
	in.Status.ServerName = "bad\x00\x1b[31m\r\n" + long
	in.Status.Health.Label = "x\x00y\nz"
	in.Status.Alerts = []core.Alert{{
		Title: "Alert\x00\u2028" + long, Subject: "\x1b[2J" + long, URL: "https://evil.example/x", Severity: "critical",
	}}
	in.Status.Devices = []core.Device{{ID: "bad\x00id", Name: strings.Repeat("N", 500), Online: true}}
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
	if len(v.Alerts) != 1 {
		t.Fatalf("alerts = %d", len(v.Alerts))
	}
	a := v.Alerts[0]
	if strings.ContainsAny(a.Title, "\x00\x1b\u2028") || len([]rune(a.Title)) > maxTitle {
		t.Fatalf("alert title not cleaned: %q", a.Title)
	}
	if a.Path != "/app" {
		t.Fatalf("hostile URL path = %q, want /app", a.Path)
	}
	if len(v.Devices) != 1 || len([]rune(v.Devices[0].Name)) > maxTitle || strings.ContainsAny(v.Devices[0].Path, "\x00 ") {
		t.Fatalf("device not cleaned: %+v", v.Devices[0])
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
