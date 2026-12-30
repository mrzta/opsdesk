package firewall

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/wire"
)

const (
	vpn  = 7 // adapters
	wifi = 9
)

type packet struct {
	to                string
	port              uint16
	proto             uint8
	local             uint16
	adapter           uint64
	in, self, service bool
	resolver          bool
}

func match[T comparable](list []T, x T) bool { return len(list) == 0 || slices.Contains(list, x) }

// passes does what Windows does with the plan: the highest weight that matches decides.
func passes(plan []Rule, p packet) bool {
	to, best, pass := netip.MustParseAddr(p.to), -1, true
	for _, r := range plan {
		if to.Is4() && !r.V4 || to.Is6() && !r.V6 || p.in && !r.In || !p.in && !r.Out ||
			r.Service && !p.service || r.Resolver && !p.resolver || r.Loopback && !p.self ||
			r.Adapter != 0 && r.Adapter != p.adapter || !match(r.Protocol, p.proto) || !match(r.Local, p.local) || !match(r.Remote, p.port) ||
			len(r.To) > 0 && !slices.ContainsFunc(r.To, func(n netip.Prefix) bool { return n.Contains(to) }) {
			continue
		}
		if int(r.Weight) > best {
			best, pass = int(r.Weight), r.Permit
		} else if int(r.Weight) == best && r.Permit != pass {
			panic("two rules of one weight disagree: " + r.Name)
		}
	}
	return pass
}

func TestPlan(t *testing.T) {
	// After Disconnect nothing is wanted: the old rules must go, or the PC has no internet left.
	if !Replaces(false, nil) || !Replaces(true, errors.New("a warning")) || Replaces(false, errors.New("refused")) {
		t.Fatal("which rules stay in place")
	}
	settings := func(address string, allowed ...string) wire.Settings {
		return wire.Settings{Addresses: []string{address}, DNS: []string{"10.8.0.1"}, Allowed: allowed}
	}
	all := settings("10.8.0.2/32", "0.0.0.0/0", "::/0")
	six := settings("fd08::2/128", "0.0.0.0/0", "::/0")
	some := settings("10.8.0.2/32", "10.8.0.0/24", "192.168.1.0/24")
	outside := settings("10.8.0.2/32", "10.9.0.0/24")
	nameless := settings("10.8.0.2/32", "0.0.0.0/0", "::/0") // a file without a DNS line
	nameless.DNS = nil

	packets := map[string]packet{
		"VPN DNS":              {to: "10.8.0.1", port: 53, proto: udp, adapter: vpn},
		"VPN DNS over Wi-Fi":   {to: "10.8.0.1", port: 53, proto: udp, adapter: wifi},
		"router DNS":           {to: "192.168.1.1", port: 53, proto: udp, adapter: wifi},
		"other DNS in the VPN": {to: "9.9.9.9", port: 53, proto: tcp, adapter: vpn},
		"IPv6 DNS":             {to: "2001:db8::53", port: 53, proto: udp, adapter: wifi},
		"DNS over TLS":         {to: "9.9.9.9", port: 853, proto: tcp, adapter: wifi},
		"Windows DoH":          {to: "9.9.9.9", port: 443, proto: tcp, adapter: wifi, resolver: true},
		"service DNS":          {to: "192.168.1.1", port: 53, proto: udp, adapter: wifi, service: true},
		"service":              {to: "2001:db8::1", port: 51820, proto: udp, adapter: wifi, service: true},
		"web in the VPN":       {to: "192.0.2.1", port: 443, proto: tcp, adapter: vpn},
		"web":                  {to: "192.0.2.1", port: 443, proto: tcp, adapter: wifi},
		"web IPv6":             {to: "2001:db8::1", port: 443, proto: tcp, adapter: wifi},
		"web IPv6 in the VPN":  {to: "2001:db8::1", port: 443, proto: tcp, adapter: vpn},
		"home server":          {to: "10.8.0.5", port: 22, proto: tcp, adapter: vpn},
		"home server, Wi-Fi":   {to: "10.8.0.5", port: 22, proto: tcp, adapter: wifi},
		"printer":              {to: "192.168.7.9", port: 9100, proto: tcp, adapter: wifi},
		"this PC":              {to: "127.0.0.1", port: 8080, proto: tcp, self: true},
		"this PC IPv6":         {to: "::1", port: 8080, proto: tcp, self: true},
		"DHCP":                 {to: "255.255.255.255", port: 67, local: 68, proto: udp, adapter: wifi},
		"neighbour":            {to: "fe80::1", port: 0, local: 135, proto: icmp6, adapter: wifi},
		"router advert":        {to: "fe80::1", port: 0, local: 134, proto: icmp6, adapter: wifi, in: true},
		"visitor":              {to: "192.168.7.9", port: 50000, local: 3389, proto: tcp, adapter: wifi, in: true},
		"visitor from the VPN": {to: "10.8.0.1", port: 50000, local: 3389, proto: tcp, adapter: vpn, in: true},
		"posing as the VPN":    {to: "10.8.0.1", port: 50000, local: 3389, proto: tcp, adapter: wifi, in: true},
		"LLMNR":                {to: "224.0.0.252", port: 5355, proto: udp, adapter: wifi},
		"NetBIOS":              {to: "192.168.7.255", port: 137, proto: udp, adapter: wifi},
		"mDNS":                 {to: "224.0.0.251", port: 5353, proto: udp, adapter: wifi},
	}
	// These work in every case.
	always := []string{"VPN DNS", "service DNS", "service", "home server", "this PC", "this PC IPv6", "DHCP", "neighbour", "router advert"}
	leaks := []string{"VPN DNS over Wi-Fi", "router DNS", "other DNS in the VPN", "IPv6 DNS", "DNS over TLS", "Windows DoH"}
	sixes := []string{"web IPv6", "web IPv6 in the VPN"}
	strangers := []string{"LLMNR", "NetBIOS"}
	for name, c := range map[string]struct {
		s               wire.Settings
		leaks, kill, up bool
		tunnel          uint64
		blocked         []string
		except          []string // of always
	}{
		"nothing switched on, all traffic":   {s: all, up: true, tunnel: vpn, blocked: []string{"web", "web IPv6", "IPv6 DNS", "DNS over TLS", "Windows DoH", "VPN DNS over Wi-Fi", "home server, Wi-Fi", "posing as the VPN"}},
		"leaks, all traffic, down":           {s: all, leaks: true, tunnel: vpn, blocked: slices.Concat(leaks, sixes, strangers, []string{"web", "home server, Wi-Fi", "posing as the VPN"})},
		"nothing switched on, some networks": {s: some, up: true, tunnel: vpn, blocked: []string{"VPN DNS over Wi-Fi", "home server, Wi-Fi", "posing as the VPN", "router DNS"}},
		"leaks, all traffic":                 {s: all, leaks: true, up: true, tunnel: vpn, blocked: slices.Concat(leaks, sixes, strangers, []string{"web", "home server, Wi-Fi", "posing as the VPN"})},
		"leaks, the server gives IPv6":       {s: six, leaks: true, up: true, tunnel: vpn, blocked: append(slices.Clone(leaks), "web IPv6", "web", "LLMNR", "NetBIOS")},
		"leaks, some networks":               {s: some, leaks: true, up: true, tunnel: vpn, blocked: append(slices.Clone(leaks), "home server, Wi-Fi", "posing as the VPN")},
		"leaks, no DNS server":               {s: nameless, leaks: true, up: true, tunnel: vpn, blocked: slices.Concat(leaks, sixes, strangers, []string{"web", "home server, Wi-Fi", "posing as the VPN"}), except: []string{"VPN DNS"}},
		"leaks, DNS outside the VPN": {s: outside, leaks: true, up: true, tunnel: vpn,
			blocked: []string{"router DNS", "other DNS in the VPN", "IPv6 DNS", "DNS over TLS", "Windows DoH"}},
		"kill switch, some networks, up": {s: some, kill: true, up: true, tunnel: vpn, blocked: []string{"VPN DNS over Wi-Fi", "home server, Wi-Fi", "posing as the VPN", "router DNS"}},
		"kill switch, some networks, down": {s: some, kill: true, tunnel: vpn, blocked: []string{"VPN DNS over Wi-Fi", "router DNS", "IPv6 DNS", "DNS over TLS",
			"Windows DoH", "web", "web IPv6", "home server, Wi-Fi", "posing as the VPN", "printer", "visitor", "LLMNR", "NetBIOS", "mDNS"}},
		"both, all traffic": {s: all, leaks: true, kill: true, up: true, tunnel: vpn,
			blocked: slices.Concat(leaks, sixes, []string{"web", "home server, Wi-Fi", "posing as the VPN", "printer", "visitor", "LLMNR", "NetBIOS", "mDNS"})},
		"both, PC start, no adapter yet": {s: all, leaks: true, kill: true,
			blocked: slices.Concat(leaks, sixes, []string{"web", "web in the VPN", "visitor from the VPN", "home server, Wi-Fi", "posing as the VPN", "printer", "visitor", "LLMNR", "NetBIOS", "mDNS"}), except: []string{"VPN DNS", "home server"}},
	} {
		plan := Plan(machine.RulesFor(c.s, c.leaks, c.kill, c.up), c.tunnel, 0)
		for what, p := range packets {
			want := !slices.Contains(c.blocked, what) && !slices.Contains(c.except, what)
			if got := passes(plan, p); got != want {
				t.Errorf("%s: %s goes through: %v", name, what, got)
			}
			if slices.Contains(always, what) && !want && !slices.Contains(c.except, what) {
				t.Errorf("%s: %s must always work", name, what)
			}
		}
	}
	if Plan(machine.Rules{}, vpn, 0) != nil {
		t.Error("rules without a reason")
	}
	// While an update replaces the service, whose tunnels may still be there.
	pia := &machine.ExitProfile{Private: "x", Exit: wire.Exit{Name: "PIA", Networks: []string{"10.8.0.0/24"}, DNS: []string{"10.0.0.243"}}}
	for name, s := range map[string]machine.State{
		"through the server":     {Want: true, Current: &machine.Profile{Settings: all}},
		"to an exit node":        {Want: true, Current: &machine.Profile{Settings: all}, Exit: pia},
		"nobody knows where yet": {Want: true, Current: &machine.Profile{Settings: all}, Exit: &machine.ExitProfile{}, LeaksAllowed: true},
	} {
		plan := Plan(machine.Hold(s), 0, 0)
		for _, what := range []string{"web", "web in the VPN", "web IPv6", "IPv6 DNS", "DNS over TLS"} {
			if passes(plan, packets[what]) {
				t.Errorf("an update, %s: %s goes through", name, what)
			}
		}
		if s.Want = false; !machine.Hold(s).None() {
			t.Errorf("an update, %s: the internet is closed although nobody is connected", name)
		}
	}
}

// Straight to an exit node: its adapter carries the internet and the names, the server's only its own networks.
func TestPlanExit(t *testing.T) {
	r := machine.Rules{Exit: true, DNS: []string{"10.0.0.243"}, Ranges: []string{"10.8.0.0/24"}, Own: []string{"10.8.0.0/24", "192.168.6.0/23"}, NoIPv6: true, Only: true}
	const exit = 11
	for _, home := range []bool{false, true} {
		for _, there := range []uint64{exit, 0} { // 0: it is being made, or not even chosen
			if r.Home, r.DNS = home, []string{"10.0.0.243"}; there == 0 {
				r.DNS = nil
			}
			plan := Plan(r, vpn, there)
			for what, c := range map[string]struct {
				p    packet
				want bool
			}{
				"web to the exit":           {packet{to: "192.0.2.1", port: 443, proto: tcp, adapter: exit}, there != 0},
				"names at the exit":         {packet{to: "10.0.0.243", port: 53, proto: udp, adapter: exit}, there != 0},
				"other names at the exit":   {packet{to: "9.9.9.9", port: 53, proto: udp, adapter: exit}, false},
				"web to the server":         {packet{to: "192.0.2.1", port: 443, proto: tcp, adapter: vpn}, false},
				"web IPv6 to the server":    {packet{to: "2001:db8::1", port: 443, proto: tcp, adapter: vpn}, false},
				"names at the server":       {packet{to: "10.8.0.1", port: 53, proto: udp, adapter: vpn}, false},
				"public names, its tunnel":  {packet{to: "9.9.9.9", port: 53, proto: udp, adapter: vpn}, false},
				"the server's page":         {packet{to: "10.8.0.1", port: 8090, proto: tcp, adapter: vpn}, true},
				"a network behind it":       {packet{to: "192.168.7.4", port: 443, proto: tcp, adapter: vpn}, true},
				"web past both":             {packet{to: "192.0.2.1", port: 443, proto: tcp, adapter: wifi}, false},
				"names at home":             {packet{to: "192.168.1.1", port: 53, proto: udp, adapter: wifi}, false},
				"names over TLS past both":  {packet{to: "9.9.9.9", port: 853, proto: tcp, adapter: wifi}, false},
				"a printer":                 {packet{to: "192.168.1.9", port: 9100, proto: tcp, adapter: wifi}, home},
				"the service to the server": {packet{to: "192.0.2.9", port: 51820, proto: udp, adapter: wifi, service: true}, true},
			} {
				if got := passes(plan, c.p); got != c.want {
					t.Errorf("exit %d, home %v: %s goes through: %v", there, home, what, got)
				}
			}
		}
	}
	r.DNS = []string{"10.0.0.243"}
	home := Rule{}
	for _, x := range Plan(r, 7, 9) {
		if x.Name == "Allow devices at home" {
			home = x
		}
	}
	for _, public := range []string{"1.1.1.1", "100.64.0.1", "172.32.0.1", "192.169.0.1"} {
		for _, p := range home.To {
			if p.Contains(netip.MustParseAddr(public)) {
				t.Fatalf("%s goes around the exit node", public)
			}
		}
	}
	if len(home.To) == 0 || home.Weight >= 9 || home.V6 {
		t.Fatalf("%+v", home)
	}
	for _, x := range Plan(r, 7, 0) {
		if x.Name == "Allow the VPN's DNS" {
			t.Fatal("names go to the server while the exit node is away")
		}
	}
}
