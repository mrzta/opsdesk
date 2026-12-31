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
	in.AppUpdate = AppUpdate{NewerVersion: "9.0.0", Waits: true}
	if a := BuildView(in).App; a.Newer != "9.0.0" || a.Busy || !strings.Contains(a.Text, "within a day, or now") {
		t.Errorf("an update that waits: %+v", a)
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
		{"refused", func(in *Input) { in.Update.Link = core.Refused }, "connected", "Protected", signInAgain},
		{"cert_changed", func(in *Input) { in.Update.Link = core.BadCert }, "connected", "Protected", signInAgain},
		{"dns_lost", func(in *Input) { in.VPN.Protection.Servers = nil }, "dns_lost", "DNS server missing", ""},
		{"rules_refused", func(in *Input) { in.VPN.Protection.Problem = "access denied" }, "rules_refused", "Windows refused the rules", "Windows refused the rules"},
		{"checking_leaks", func(in *Input) { in.CheckingLeaks = true }, "checking_leaks", "Protected", ""},
		{"app_update_installing", func(in *Input) { in.AppUpdate.Installing = true }, "app_update_installing", "Protected", "Installing the " + brand.This.Name + " app"},
		{"offline", func(in *Input) { in.Update.Link = core.Offline }, "connected", "Protected", "Exit nodes not available"},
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

			if tc.name == "other_exit" && (v.Exits.Current != "uk" || v.VPN.Seen != "The address of uk") {
				t.Fatalf("exit facts = %q / %q", v.Exits.Current, v.VPN.Seen)
			}
			if tc.name == "connected" && (v.VPN.Line != "Connected for 2 h 14 min" || v.Prot.Short != "Nothing goes past the VPN" || v.Prot.Always == "") {
				t.Fatalf("connected: %+v %+v", v.VPN, v.Prot)
			}
			if !in.VPN.There() || !in.VPN.Connected { // nothing is protected then, whatever else is going on
				if strings.HasPrefix(v.VPN.Title, "Protected") || v.VPN.Tone == "ok" {
					t.Fatalf("shown as working: %+v", v.VPN)
				}
			}
			if _, err := json.Marshal(v); err != nil {
				t.Fatalf("view is not JSON: %v", err)
			}
		})
	}
}

// While the exit node is not there nothing goes out: that is said, never "Protected", and after a failure there are two
// ways out.
func TestOnHold(t *testing.T) {
	const silent = "The exit node does not answer, so the internet is on hold."
	for name, c := range map[string]struct {
		st                 wire.Status
		said, title, line  string
		server, connecting bool
	}{
		"first connection":    {st: wire.Status{Waiting: true}, title: "Connecting...", line: "Contacting your server."},
		"asking the server":   {st: wire.Status{Waiting: true, Handshake: 9, Message: "Connected with this PC's own key."}, title: "Connecting...", line: "Asking your server"},
		"the server is mute":  {st: wire.Status{Waiting: true, Message: "Your server does not answer."}, title: "Connecting...", line: "Your server does not answer."},
		"it could not say":    {st: wire.Status{Waiting: true, Handshake: 9}, said: "No answer.", title: "Connecting...", line: "No answer.", server: true},
		"just chosen":         {st: wire.Status{Exit: "PIA-Belgium", ExitLost: true, Message: "Connected with this PC's own key."}, title: "Connecting to PIA-Belgium...", line: "Nothing goes out until it is there."},
		"the provider is off": {st: wire.Status{Exit: "PIA-Belgium", ExitLost: true}, said: "PIA refused.", title: "Connecting to PIA-Belgium...", line: "PIA refused.", server: true},
		"does not answer":     {st: wire.Status{Exit: "PIA-Belgium", ExitLost: true, Message: silent}, title: "Connecting to PIA-Belgium...", line: silent, server: true},
	} {
		in := baseInput()
		c.st.Phase, c.st.Want, c.st.Protection = "active", true, &wire.Protection{DNS: true, DNSHeld: true, IPv6Held: true, Kill: true, KillHeld: true, Blocking: true}
		in.VPN, in.ExitSaid, in.CheckingLeaks, in.AppUpdate.Installing = &c.st, c.said, true, true
		v := BuildView(in).VPN
		if v.Title != c.title || !strings.HasPrefix(v.Line, c.line) || v.Tone != "warn" || v.PrimaryAction != "disconnect" ||
			(v.SecondaryAction == "use_server") != c.server || v.Seen != "Not known yet" {
			t.Errorf("%s: %+v", name, v)
		}
	}
	if _, err := ParseAction(`{"action":"use_server"}`); err != nil {
		t.Error("the way out does nothing:", err)
	}
}

// With DNS leak protection off the internet goes through the VPN, but not every name does: that is no "Protected".
func TestNamesNotProtected(t *testing.T) {
	in := baseInput()
	in.VPN.Protection = &wire.Protection{Servers: in.VPN.Protection.Servers}
	for name, change := range map[string]func(){
		"connected": func() {}, "checking": func() { in.CheckingLeaks = true }, "updating": func() { in.CheckingLeaks, in.AppUpdate.Installing = false, true },
	} {
		change()
		if v := BuildView(in).VPN; v.Title != "Connected, but names are not protected" || v.Tone != "warn" || v.PrimaryAction != "disconnect" {
			t.Errorf("%s: %+v", name, v)
		}
	}
}

// With only some networks in the VPN nothing may sound as if the internet went through it.
func TestOnlyTheOwnNetwork(t *testing.T) {
	in := baseInput()
	in.VPN.Protection.Partial, in.Status.Me.Exit = true, ""
	for name, change := range map[string]func(){
		"connected": func() {}, "checking": func() { in.CheckingLeaks = true }, "updating": func() { in.CheckingLeaks, in.AppUpdate.Installing = false, true },
	} {
		change()
		v := BuildView(in)
		if v.VPN.Title != "Connected" || v.VPN.Seen != "Your normal address" || v.Exits.Current != "No exit node" || v.Prot.Always != "" ||
			v.Prot.Short != "Only your own network" || !strings.Contains(v.Prot.KillName, "when the VPN drops") {
			t.Errorf("%s: %+v %+v %+v", name, v.VPN, v.Prot, v.Exits)
		}
		data, _ := json.Marshal(v)
		for _, never := range []string{"Protected", "hrough the VPN", "hrough your server\"", "No leak"} {
			if strings.Contains(string(data), never) {
				t.Errorf("%s: %q is said: %s", name, never, data)
			}
		}
	}
	in.CheckingLeaks, in.AppUpdate.Installing = false, false
	if v := BuildView(in).VPN; !strings.Contains(v.Line, "Only your own network uses the VPN; websites see your normal address") {
		t.Errorf("not said: %q", v.Line)
	}
}

func TestSeen(t *testing.T) {
	for want, change := range map[string]func(*Input){
		"203.0.113.10":          func(in *Input) { in.Status.Me.Exit, in.VPN.Server = "", "203.0.113.10:51820" },
		"Your server's address": func(in *Input) { in.Status.Me.Exit, in.VPN.Server = "", "vpn.example.com:51820" },
		"The address of Home":   func(*Input) {},
		"203.0.113.7":           func(in *Input) { in.Addresses = map[string]string{"Home": "203.0.113.7"} },
		"The address of PIA":    func(in *Input) { in.Status, in.VPN.Exit = nil, "PIA" },
		"Not known yet":         func(in *Input) { in.Status = nil },
		"Your normal address":   func(in *Input) { in.VPN.Want = false },
	} {
		in := baseInput()
		change(&in)
		if got := BuildView(in).VPN.Seen; got != want {
			t.Errorf("%q, want %q", got, want)
		}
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
		if v = BuildView(in); v.VPN.PrimaryAction != "connect" || len(v.Notices) != 1 || v.Notices[0].Action != "sign_in" {
			t.Fatalf("link %v: %+v %+v", link, v.VPN, v.Notices)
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
	if !v.Prot.DNSOn || !v.Prot.HasService {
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
	if len([]rune(v.Leaks.Line)) > maxText || len(v.Notices) == 0 || len([]rune(v.Notices[0].Text)) > maxText {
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

// The page that connects this PC is there while there is nothing else to show, and when somebody asks for another server.
func TestTheLoginPage(t *testing.T) {
	for name, c := range map[string]struct {
		set         func(*Input)
		there, back bool
	}{
		"connected":                        {func(*Input) {}, false, false},
		"the service is starting":          {func(in *Input) { in.VPN, in.HasToken, in.Seen = nil, false, false }, false, false},
		"nothing yet":                      {func(in *Input) { in.VPN, in.HasToken = nil, false }, true, false},
		"nothing yet, the server is known": {func(in *Input) { in.VPN, in.HasToken, in.Login.Who = nil, false, true }, true, true},
		"another server":                   {func(in *Input) { in.Login.Open = true }, true, true},
	} {
		in := baseInput()
		in.Seen = true
		c.set(&in)
		in.Login.Problem = "No.\x00"
		if l := BuildView(in).Login; (l != nil) != c.there || l != nil && (l.Back != c.back || l.Problem != "No.") {
			t.Errorf("%s: %+v", name, l)
		}
	}
}

// The front page always says which network this PC is on, and never "shared" while nobody gets there.
func TestThisNetwork(t *testing.T) {
	const net = "192.168.1.0/24"
	share := func(state string, active, away bool) func(*Input) {
		return func(in *Input) {
			in.VPN.Share = &wire.ShareStatus{Net: net, Active: active, Away: away}
			in.Status.Me.LAN = &core.LAN{State: state, Net: net}
		}
	}
	for name, tc := range map[string]struct {
		change  func(*Input)
		short   string
		on, can bool
		ask     bool
	}{
		"nothing":       {func(*Input) {}, net + ", not shared", false, true, false},
		"no network":    {func(in *Input) { in.VPN.LAN = "" }, "None found", false, false, false},
		"a strange one": {func(in *Input) { in.VPN.LAN = "203.0.113.0/24" }, "203.0.113.0/24, not shared", false, false, false},
		"old server":    {func(in *Input) { in.Status.Me.LAN = nil }, net + ", not shared", false, false, false},
		"no server":     {func(in *Input) { in.Update.Link = core.Offline }, net + ", not shared", false, false, false},
		"asked":         {share("asked", false, false), net + ", waiting for the admin", true, true, true},
		"refused":       {share("refused", false, false), net + ", not allowed", true, true, true},
		"allowed":       {share("on", false, false), net + ", connecting", true, true, false},
		"shared":        {share("on", true, false), net + ", shared", true, true, false},
		"away": {func(in *Input) {
			share("on", false, true)(in)
			in.VPN.LAN = "10.0.0.0/24"
		}, "10.0.0.0/24, not shared here", true, true, false},
		"disconnected": {func(in *Input) {
			share("on", false, false)(in)
			in.VPN.Want, in.VPN.Connected = false, false
		}, net + ", paused", true, true, false},
	} {
		in := baseInput()
		in.VPN.LAN, in.Status.Me.LAN = net, &core.LAN{State: "off"}
		tc.change(&in)
		if v := BuildView(in).LAN; v.Short != tc.short || v.On != tc.on || v.CanChange != tc.can || v.Ask != tc.ask || v.Note == "" {
			t.Errorf("%s: %+v", name, v)
		}
	}
	in := baseInput()
	in.VPN = &wire.Status{Phase: "idle"}
	if v := BuildView(in).LAN; v.Short != "" {
		t.Errorf("without a VPN: %+v", v)
	}
}

func TestYourDevices(t *testing.T) {
	in := baseInput()
	if v := BuildView(in).Names; v.Short != "" || v.List != nil {
		t.Errorf("a server from before: %+v", v)
	}
	in.Status.Me.Names = []core.Name{}
	if v := BuildView(in).Names; v.Short != "None yet" || !strings.Contains(v.Note, "Sign in") {
		t.Errorf("none: %+v", v)
	}
	in.Status.Me.Names = []core.Name{{Address: "10.8.0.3", Device: "Pixel 9"}, {Address: "8.8.8.8"}}
	if v := BuildView(in).Names; v.Short != "1, by address" || len(v.List) != 1 || !strings.Contains(v.Note, "chooses") {
		t.Errorf("no ending yet: %+v", v)
	}
	// An ending that is a domain of the internet is as every other: the names are there, and nothing is asked.
	in.Status.Me.Ending = "vpn.example.com"
	in.Status.Me.Names = []core.Name{{Name: "pixel.vpn.example.com", Address: "10.8.0.3", Device: "Pixel 9"}, {Name: "www.example.com", Address: "10.8.0.4"}}
	if v := BuildView(in); v.Names.Short != "pixel.vpn.example.com" || len(v.Names.List) != 1 || len(v.Notices) != 0 {
		t.Errorf("a domain: %+v %+v", v.Names, v.Notices)
	}
	in.Status.Me.Ending = ""
	in.Status.Me.Names = []core.Name{{Name: "pixel.internal", Address: "10.8.0.3", Device: "Pixel 9"}, {Name: "google.com", Address: "10.8.0.4"}}
	if v := BuildView(in).Names; v.Short != "pixel.internal" || len(v.List) != 1 || v.List[0].Device != "Pixel 9" {
		t.Errorf("one, and one that is wrong: %+v", v)
	}
	in.Status.Me.Names = append(in.Status.Me.Names, core.Name{Name: "printer.internal", Address: "192.168.1.20"})
	in.VPN.NamesProblem = "in use"
	if v := BuildView(in).Names; v.Short != "2, by name" || !strings.Contains(v.Note, "in use") {
		t.Errorf("two: %+v", v)
	}
	in.Update.Link = core.Offline
	if v := BuildView(in).Names; v.Short != "" {
		t.Errorf("offline: %+v", v)
	}
}
