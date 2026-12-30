package ui

import (
	"errors"
	"strings"
	"testing"
	"time"

	"wintray/internal/core"
	"wintray/internal/payload"
	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/wire"
)

func TestAbout(t *testing.T) {
	s := &core.Status{Missing: []string{"exits"}}
	if got := StatusLine(core.Update{Link: core.Live, Status: s}, nil); !strings.HasSuffix(got, "Some parts could not be read") {
		t.Fatal(got)
	}
	about, licences := AboutText(s), payload.Licenses()
	if !strings.Contains(about, "Copyright (c) 2026") || !strings.Contains(about, "GNU AGPL") || !strings.Contains(licences, "Additional permission under section 7") || !strings.Contains(licences, "WireGuard LLC") || !strings.Contains(licences, "The Go Authors") {
		t.Fatal(about, licences)
	}
}

func TestVPNTexts(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for want, s := range map[string]*wire.Status{
		"not set up":   nil,
		"changing":     {Phase: "testing"},
		"disconnected": {Phase: "active"},
		"connecting":   {Phase: "active", Want: true},
		"✓ VPN":        {Phase: "active", Want: true, Connected: true, Handshake: now.Unix() - 130, Rx: 5 << 20},
	} {
		if line, detail := VPNLine(s, now); !strings.Contains(line, want) || strings.HasPrefix(want, "✓") && detail != "Last contact 2 min ago, 5.0 MB in, 0 kB out" {
			t.Errorf("%q: %q %q", want, line, detail)
		}
	}
	on := &wire.Protection{DNS: true, DNSHeld: true, Kill: true, KillHeld: true, IPv6Held: true, Servers: []string{"10.8.0.1"}}
	up := &wire.Status{Phase: "active", Want: true, Connected: true, Protection: on}
	if a, b, notes := ProtectionLines(up); a != "✓ "+leaksLabel || b != "✓ Close the home network too" || len(notes) != 1 || !strings.Contains(notes[0], "closed when the VPN drops") {
		t.Error(a, b, notes)
	}
	hold := &wire.Status{Phase: "active", Want: true, Exit: "PIA", Protection: &wire.Protection{DNS: true, DNSHeld: true}}
	if line, detail := VPNLine(hold, now); line != "VPN: connecting to PIA..." || !strings.HasPrefix(detail, "Nothing goes out") {
		t.Error(line, detail)
	}
	some := &wire.Status{Phase: "active", Want: true, Connected: true, Protection: &wire.Protection{DNS: true, DNSHeld: true, Partial: true, Servers: on.Servers}}
	down := &wire.Status{Phase: "active", Want: true, Protection: &wire.Protection{DNS: true, DNSHeld: true, Kill: true, KillHeld: true, Blocking: true, Servers: on.Servers}}
	for want, c := range map[string]struct {
		news outageNews
		st   *wire.Status
	}{
		"PIA does not answer|" + machine.ExitSilent:               {outageDropped, hold},
		"VPN dropped: internet on hold|" + machine.NoAnswer:       {outageDropped, down},
		"VPN dropped|" + machine.NoNetworks:                       {outageDropped, some},
		"VPN dropped: internet on hold|" + machine.NoAnswer + " ": {outageBlocked, some},
	} {
		if n := OutageNote(c.news, c.st); n.Title+"|"+n.Body != strings.TrimSpace(want) {
			t.Errorf("%q", n.Title+"|"+n.Body)
		}
	}
	if _, detail := VPNLine(down, now); detail != noNames {
		t.Error(detail)
	}
	for name, c := range map[string]struct {
		s    wire.Status
		says string
	}{
		"disconnected":  {wire.Status{Phase: "active", Protection: &wire.Protection{DNS: true, Kill: true, Servers: on.Servers}}, "starts when you connect"},
		"refused":       {wire.Status{Phase: "active", Want: true, Protection: &wire.Protection{DNS: true, Kill: true, Servers: on.Servers, Problem: "x"}}, "Windows refused"},
		"no DNS server": {wire.Status{Phase: "active", Want: true, Connected: true, Protection: &wire.Protection{DNS: true}}, "gives no DNS server"},
	} {
		a, b, notes := ProtectionLines(&c.s)
		if all := a + b + strings.Join(notes, ""); strings.Contains(all, "✓") || !strings.Contains(all, c.says) {
			t.Errorf("%s: %s", name, all)
		}
	}
	if !strings.Contains(KillPrompt(&wire.Protection{Partial: true}), "3 minutes") || !strings.Contains(KillPrompt(on), "closed anyway when the VPN drops") {
		t.Error("the kill switch is not explained")
	}
	for want, got := range map[string]string{
		"No leak found: nothing gets past the VPN. Windows asks your server (10.8.0.1). Others are blocked, and so is IPv6": LeakLine(up, false, true, true, false, false, "10.8.0.1"),
		"Leak: a program can reach the internet past":                   LeakLine(up, true, true, true, false, false, "10.8.0.1"),
		"Leak: programs can ask other":                                  LeakLine(up, false, false, true, false, false, "10.8.0.1"),
		"Leak: IPv6":                                                    LeakLine(up, false, true, false, false, false, "10.8.0.1"),
		"Other DNS servers are blocked, but IPv6 could not be checked.": LeakLine(up, false, true, false, true, false, "10.8.0.1"),
		"Other DNS servers are blocked, but Windows does not ask yours": LeakLine(up, false, true, true, false, false, "192.168.1.1"),
		"No leak, but the VPN is down":                                  LeakLine(down, false, true, true, false, false, "10.8.0.1"),
		"No leak: nothing goes out":                                     LeakLine(hold, false, true, true, false, false, ""),
		"Only your own network uses the VPN; websites see your normal address. Windows asks your server": LeakLine(some, true, true, false, false, false, "10.8.0.1"),
		"Not protected":                LeakLine(nil, false, false, false, false, false, ""),
		"Leaks are possible: DNS leak": LeakLine(&wire.Status{Want: true, Protection: &wire.Protection{Servers: on.Servers}}, false, false, false, false, false, "10.8.0.1"),
	} {
		if !strings.HasPrefix(got, want) {
			t.Errorf("want %q, got %q", want, got)
		}
	}
	if !strings.Contains(WiderPrompt([]string{"0.0.0.0/0"}), "ALL internet traffic") || strings.Contains(WiderPrompt([]string{"10.9.0.0/24\n"}), "ALL") {
		t.Error("the question does not say what changes")
	}
	if q := WiderPrompt([]string{wire.Less + "0.0.0.0/0"}); !strings.Contains(q, "past the VPN") || !strings.Contains(q, "home address") || strings.Contains(q, "more") {
		t.Errorf("less traffic is asked as %q", q)
	}
	if core.JoinCode("abcd-efgh-jkmn-pqr2") != "ABCDEFGHJKMNPQR2" || core.JoinCode("odk_token") != "" {
		t.Error("one-time code")
	}
}

func TestExitChoices(t *testing.T) {
	s := &core.Status{Me: core.Me{Scope: "look", Exit: "home", Choices: []string{"home"}}}
	choices, why := ExitChoices(s, true)
	if len(choices) != 2 || choices[0].Current || !choices[1].Current || why == "" {
		t.Fatal(choices, why)
	}
	s.Me.Device = "my pc"
	some := &wire.Status{Phase: "active", Want: true, Connected: true, Protection: &wire.Protection{Partial: true}}
	if got := ExitLine(s, nil); got != "Internet: through your server to home, which does not answer" {
		t.Error(got)
	}
	s.Exits.Nodes = []core.ExitNode{{Name: "home", Exit: true}}
	if a, b := ExitLine(s, nil), ExitLine(s, some); a != "Internet: through your server to home" || b != "Internet: not through the VPN" {
		t.Error(a, b)
	}
	if got := ExitNews("uk", "203.0.113.7") + ExitNews("", ""); got != "Your internet now leaves through uk (203.0.113.7).Your internet now leaves through your server." {
		t.Error(got)
	}
	s.Me.Scope, s.Me.CanSetExit = "exit", true
	if _, why = ExitChoices(s, true); why != "" {
		t.Fatal(why)
	}
}

// Only a clear answer lets the internet out through the server.
func TestWhereTo(t *testing.T) {
	me := func(exit, direct string, can bool) *core.Status {
		return &core.Status{Me: core.Me{Device: "pc", Exit: exit, DirectExit: direct, CanSetExit: can, Direct: []string{"PIA"}}}
	}
	for name, c := range map[string]struct {
		s    *core.Status
		err  error
		want string
		wait bool
	}{
		"your server":                {s: me("", "", true)},
		"only the server gets there": {s: me("office", "", true)},
		"chosen on the server":       {s: me("PIA", "", true), want: "PIA"},
		"straight before":            {s: me("", "PIA", true), want: "PIA"},
		"an exit that is gone":       {s: me("", "Mullvad", true), want: "Mullvad"},
		"the exits are not read":     {s: me("", "", false), wait: true},
		"no answer":                  {err: errors.New("timeout"), wait: true},
	} {
		if got, err := whereTo(c.s, c.err); got != c.want || (err != nil) != c.wait {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

func TestOwnExit(t *testing.T) {
	s := &core.Status{}
	s.Me.Device, s.Me.Choices, s.Me.Direct = "pc", []string{"PIA-Belgium", "office"}, []string{"PIA-Belgium"}
	vpn := &wire.Status{Phase: "active", Want: true, Connected: true, Exit: "PIA-Belgium"}
	if got := withOwnExit(s, vpn); got.Me.Exit != "PIA-Belgium" || s.Me.Exit != "" {
		t.Fatalf("%+v", got.Me)
	}
	if got := ExitLine(withOwnExit(s, vpn), vpn); got != "Internet: straight to PIA-Belgium" {
		t.Fatal(got)
	}
	if got := exitToMake(s, true, vpn); got != "" {
		t.Fatalf("a working connection is made again: %q", got)
	}
	vpn.ExitLost, vpn.Connected = true, false
	if got := exitToMake(s, false, vpn); got != "PIA-Belgium" {
		t.Fatalf("lost: %q", got)
	}
	if got := ExitLine(withOwnExit(s, vpn), vpn); got != "Internet: on hold until PIA-Belgium answers" {
		t.Fatal(got)
	}
	vpn = &wire.Status{Phase: "active", Want: true, Waiting: true}
	if got := withOwnExit(s, vpn); got.Me.Exit != "Not known yet" || ExitLine(got, vpn) != "Internet: on hold until your server says where it goes" {
		t.Fatalf("%+v", got.Me)
	}
	// The server carries one this PC can reach by itself: taken over. One only the server reaches stays.
	vpn = &wire.Status{Phase: "active", Want: true}
	for exit, want := range map[string]string{"PIA-Belgium": "PIA-Belgium", "office": "", "": ""} {
		s.Me.Exit = exit
		if got := exitToMake(s, true, vpn); got != want {
			t.Fatalf("%q: %q", exit, got)
		}
	}
	// The server carries nothing of this PC any more, but the app was installed again and does not know that.
	s.Me.Exit, s.Me.DirectExit = "", "PIA-Paris"
	if got := exitToMake(s, true, vpn); got != "PIA-Paris" {
		t.Fatalf("locked out: %q", got)
	}
	vpn.Exit, vpn.Connected = "PIA-Belgium", true
	if got := exitToMake(s, true, vpn); got != "" {
		t.Fatalf("a working connection gave way to what the server remembers: %q", got)
	}
	vpn.Want, s.Me.Exit = false, "PIA-Belgium"
	if got := exitToMake(s, true, vpn); got != "" {
		t.Fatalf("disconnected: %q", got)
	}
}
