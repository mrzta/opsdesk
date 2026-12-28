package ui

import (
	"strings"
	"testing"
	"time"

	"wintray/internal/core"
	"wintray/internal/payload"
	"wintray/internal/vpn/wire"
)

func TestAbout(t *testing.T) {
	s := &core.Status{Missing: []string{"exits"}}
	if got := StatusLine(core.Update{Link: core.Live, Status: s}, nil); !strings.HasSuffix(got, "Some parts could not be read") {
		t.Fatal(got)
	}
	about, licences := AboutText(s), payload.Licenses()
	if !strings.Contains(about, "Copyright (c) 2026") || !strings.Contains(licences, "WireGuard LLC") || !strings.Contains(licences, "The Go Authors") {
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
	if a, b, notes := ProtectionLines(up); a != "✓ "+leaksLabel || b != "✓ "+killLabel || notes != nil {
		t.Error(a, b, notes)
	}
	down := &wire.Status{Phase: "active", Want: true, Protection: &wire.Protection{DNS: true, DNSHeld: true, Kill: true, KillHeld: true, Blocking: true, Servers: on.Servers}}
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
	if !strings.Contains(KillPrompt(&wire.Protection{Partial: true}), "3 minutes") || !strings.Contains(KillPrompt(on), "Printers") {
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
		"Not protected":                                                 LeakLine(nil, false, false, false, false, false, ""),
		"Leaks are possible: DNS leak":                                  LeakLine(&wire.Status{Want: true, Protection: &wire.Protection{Servers: on.Servers}}, false, false, false, false, false, "10.8.0.1"),
	} {
		if !strings.HasPrefix(got, want) {
			t.Errorf("want %q, got %q", want, got)
		}
	}
	if !strings.Contains(WiderPrompt([]string{"0.0.0.0/0"}), "ALL internet traffic") || strings.Contains(WiderPrompt([]string{"10.9.0.0/24\n"}), "ALL") {
		t.Error("the question does not say what changes")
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
	if got := ExitLine(s, nil); got != "Internet: through home, which does not answer" {
		t.Error(got)
	}
	s.Exits.Nodes = []core.ExitNode{{Name: "home", Exit: true}}
	if a, b := ExitLine(s, nil), ExitLine(s, some); a != "Internet: through home" || b != "Internet: not through the VPN" {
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
	vpn.ExitLost = true
	if got := exitToMake(s, false, vpn); got != "PIA-Belgium" {
		t.Fatalf("lost: %q", got)
	}
	// The server carries one this PC can reach by itself: taken over. One only the server reaches stays.
	vpn = &wire.Status{Phase: "active", Want: true}
	for exit, want := range map[string]string{"PIA-Belgium": "PIA-Belgium", "office": "", "": ""} {
		s.Me.Exit = exit
		if got := exitToMake(s, true, vpn); got != want {
			t.Fatalf("%q: %q", exit, got)
		}
	}
	vpn.Want, s.Me.Exit = false, "PIA-Belgium"
	if got := exitToMake(s, true, vpn); got != "" {
		t.Fatalf("disconnected: %q", got)
	}
}
