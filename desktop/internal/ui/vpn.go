package ui

import (
	"fmt"
	"strings"
	"time"

	"wintray/internal/core"
	"wintray/internal/vpn/wire"
	"wintray/internal/window"
)

const (
	leaksLabel = "DNS leak protection"
	leaksNote  = "This PC looks up names only at your server."
	noNames    = "The VPN is down, so names cannot be looked up. Disconnect to use the normal DNS."
)

// KillPrompt is said before the kill switch goes on.
func KillPrompt(p *wire.Protection) string {
	name, _ := window.KillWords(p)
	text := "The internet is closed anyway when the VPN drops, with or without this. "
	if p != nil && p.Partial {
		text = "Only some networks go through your VPN, so a drop is noticed after up to 3 minutes. From then on this PC reaches nothing else until the VPN is back. "
	}
	return name + "?\n\n" + text + "Printers, network drives and other devices at home are then out of reach.\n\n\"Disconnect the VPN\" lifts it, and so does switching it off here."
}

// ProtectionLines are the two lines of the Protection submenu and what is said below them. A tick
// means that the service has it in place now, not that it was asked for.
func ProtectionLines(s *wire.Status) (leaks, kill string, notes []string) {
	p := s.Protection
	line := func(label string, on, held bool, why string) string {
		switch {
		case held:
			return "✓ " + label
		case !on:
			return label
		case p.Problem != "":
			why = "not in place"
		case !s.Want || s.Phase == "idle":
			why = "starts when you connect"
		}
		return label + " (" + why + ")"
	}
	leaks = line(leaksLabel, p.DNS, p.DNSHeld, "not in place")
	killName, _ := window.KillWords(p)
	kill = line(killName, p.Kill, p.KillHeld, "not in place")
	if p.DNS && s.Phase != "idle" && len(p.Servers) == 0 && !s.OnHold() {
		if !p.DNSHeld {
			leaks = leaksLabel + " (not in place)"
		}
		notes = append(notes, "Your server gives no DNS server")
	}
	if p.Problem != "" {
		notes = append(notes, "Windows refused the rules. Trying again...")
	}
	switch {
	case p.Blocking || s.OnHold():
		notes = append(notes, "Nothing goes out until the VPN is back")
	case s.Want && !p.Partial:
		notes = append(notes, "The internet is closed when the VPN drops")
	}
	return leaks, kill, notes
}

// namesDown reports whether nothing can be looked up because the VPN is down.
func namesDown(s *wire.Status) bool {
	return s != nil && s.Want && !s.Connected && s.Protection != nil && s.Protection.DNSHeld && !s.OnHold()
}

// LeakLine is the one line "Check for leaks" answers with. What was tried counts, not what the
// service says.
func LeakLine(s *wire.Status, around, dnsBlocked, ipv6Blocked, ipv6Unknown, nameRules bool, dns string) string {
	uses := "Windows has no DNS server now."
	ours := false
	if dns != "" {
		uses = "Windows asks " + dns + "."
	}
	if s == nil || s.Protection == nil || !s.Want {
		return "Not protected, because the VPN is not connected. " + uses
	}
	for _, d := range s.Protection.Servers {
		ours = ours || d == dns
	}
	if ours {
		uses = "Windows asks your server (" + dns + ")."
		if s.Exit != "" {
			uses = "Windows asks the exit node (" + dns + ")."
		}
	}
	protectedIPv6 := s.Protection.IPv6Held || s.Protection.DNS && !s.Protection.Partial
	sixth := !ipv6Blocked && !ipv6Unknown && protectedIPv6
	sixthUnknown := ipv6Unknown && protectedIPv6
	switch {
	case around && !s.Protection.Partial:
		return "Leak: a program can reach the internet past the VPN. " + uses
	case !dnsBlocked && !s.Protection.DNS:
		return "Leaks are possible: DNS leak protection is off. " + uses
	case !dnsBlocked && len(s.Protection.Servers) == 0:
		return "Leaks are possible: your server gives no DNS server. " + uses
	case !dnsBlocked:
		return "Leak: programs can ask other DNS servers. " + uses
	case sixth:
		return "Leak: IPv6 goes around the VPN. " + uses
	case sixthUnknown:
		return "Other DNS servers are blocked, but IPv6 could not be checked. " + uses
	case s.OnHold():
		return "No leak: nothing goes out until the exit node is there."
	case !ours:
		return "Other DNS servers are blocked, but Windows does not ask yours first. " + uses
	case !s.Connected:
		return "No leak, but the VPN is down, so names cannot be looked up."
	}
	text := "No leak found: nothing gets past the VPN. "
	if s.Protection.Partial {
		text = "Only your own network uses the VPN; websites see your normal address. "
	}
	text += uses + " Others are blocked"
	if s.Protection.IPv6Held {
		text += ", and so is IPv6 around the VPN"
	}
	if nameRules {
		return text + ". Other software has name rules in Windows; those names may not be found."
	}
	return text + "."
}

// ExitLine says where this PC's internet leaves, in every menu. "" when the server does not know this PC.
func ExitLine(s *core.Status, vpn *wire.Status) string {
	if s == nil || s.Me.Device == "" {
		return ""
	}
	if containsMissing(s.Missing, "exits") {
		return "Internet: unknown"
	}
	if vpn != nil && vpn.Phase == "active" && (!vpn.Want || vpn.Protection != nil && vpn.Protection.Partial) {
		return "Internet: not through the VPN"
	}
	if vpn != nil && vpn.OnHold() {
		if vpn.Waiting {
			return "Internet: on hold until your server says where it goes"
		}
		return MenuText("Internet: on hold until " + vpn.Exit + " answers")
	}
	if s.Me.Exit == "" {
		return "Internet: through your server"
	}
	if vpn != nil && vpn.Exit == s.Me.Exit {
		return MenuText("Internet: straight to " + s.Me.Exit)
	}
	for _, n := range s.Exits.Nodes {
		if n.Name == s.Me.Exit && n.Exit && n.Lost == 0 {
			return MenuText("Internet: through your server to " + n.Name)
		}
	}
	return MenuText("Internet: through your server to " + s.Me.Exit + ", which does not answer")
}

// ExitNews is the notification after a change of the exit node.
func ExitNews(exit, address string) string {
	if exit == "" {
		return "Your internet now leaves through your server."
	}
	text := "Your internet now leaves through " + stripControl(exit)
	if address != "" {
		text += " (" + address + ")"
	}
	return text + "."
}

// VPNLine is the menu's first line about the VPN and, when there is any, the line below it.
func VPNLine(s *wire.Status, now time.Time) (line, detail string) {
	switch {
	case s == nil:
		return "VPN: not set up in this app", ""
	case s.Phase == "idle":
		return "VPN: not set up in this app", MenuText(s.Message)
	case s.Phase != "active":
		return "VPN: changing...", MenuText(s.Message)
	case !s.Want:
		return "VPN: disconnected", ""
	case s.OnHold() && s.Exit != "":
		return MenuText("VPN: connecting to " + s.Exit + "..."), "Nothing goes out until it is there"
	case s.OnHold():
		return "VPN: connecting...", "Nothing goes out until your server says where to"
	case namesDown(s):
		return "VPN: connecting...", noNames
	case !s.Connected:
		return "VPN: connecting...", MenuText(s.Message)
	}
	seen := "just now"
	if d := now.Sub(time.Unix(s.Handshake, 0)); d >= time.Minute {
		seen = fmt.Sprintf("%d min ago", int(d/time.Minute))
	}
	return "✓ VPN: connected", fmt.Sprintf("Last contact %s, %s in, %s out", seen, size(s.Rx), size(s.Tx))
}

func size(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d kB", n>>10)
}

// widerText says what the server wants to add or to leave out.
func widerText(list []string) string {
	var more, less []string
	all := false
	for _, r := range list {
		if gone, ok := strings.CutPrefix(r, wire.Less); ok {
			less = append(less, gone)
			continue
		}
		more = append(more, r)
		all = all || strings.HasSuffix(r, "/0") || strings.HasSuffix(r, "/1")
	}
	var text []string
	if len(less) > 0 {
		text = append(text, "The server wants this to go past the VPN of this PC from now on:\n\n"+strings.Join(shorten(less), ", ")+
			"\n\nWebsites there see your home address then.")
	}
	if len(more) > 0 {
		text = append(text, "The server wants to send more through the VPN of this PC than you agreed to:\n\n"+strings.Join(shorten(more), ", "))
	}
	if all {
		text = append(text, "This means ALL internet traffic of this PC goes through the server.")
	}
	return strings.Join(text, "\n\n")
}

// WiderPrompt is that question for a change while the VPN runs, such as another exit node.
func WiderPrompt(list []string) string {
	return widerText(list) + "\n\nAllow this? If you did not expect it, choose No and nothing changes."
}
