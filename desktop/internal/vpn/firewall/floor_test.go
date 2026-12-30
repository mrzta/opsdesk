package firewall

import (
	"reflect"
	"slices"
	"testing"

	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/wire"
)

// TestFloor: what stays in Windows without the service lets nothing past the VPN, and never closes what the service's
// own rules leave open, because both are in one sublayer where the highest weight decides.
func TestFloor(t *testing.T) {
	all := wire.Settings{Addresses: []string{"10.8.0.2/32"}, DNS: []string{"10.8.0.1"}, Allowed: []string{"0.0.0.0/0", "::/0"}}
	some := wire.Settings{Addresses: []string{"10.8.0.2/32"}, DNS: []string{"10.8.0.1"}, Allowed: []string{"10.8.0.0/24", "192.168.1.0/24"}}
	exit := machine.Rules{Exit: true, Only: true, Home: true, Names: true, NoIPv6: true, DNS: []string{"10.0.0.243"}, Own: []string{"10.8.0.0/24"}, Ranges: []string{"10.8.0.0/24"}}
	for name, r := range map[string]machine.Rules{
		"all": machine.RulesFor(all, true, false, true), "all, switch": machine.RulesFor(all, true, true, false), "all, leaks allowed": machine.RulesFor(all, false, false, true),
		"some": machine.RulesFor(some, true, false, true), "some, switch, down": machine.RulesFor(some, true, true, false), "exit": exit,
	} {
		floor, plan := Floor(r), Plan(r, vpn, wifi+1)
		if 4*len(floor) > FloorMost {
			t.Errorf("%s: %d rules are more than can be taken away again", name, len(floor))
		}
		for _, x := range floor {
			if x.Adapter != 0 {
				t.Errorf("%s: %q names an adapter, which is another one after a restart", name, x.Name)
			}
			if !slices.ContainsFunc(plan, func(y Rule) bool { return reflect.DeepEqual(x, y) }) {
				t.Errorf("%s: %q holds without the service but not with it", name, x.Name)
			}
		}
		// Together they decide as the plan alone does.
		both := slices.Concat(floor, plan)
		for _, p := range []packet{
			{to: "1.1.1.1", port: 443, proto: tcp, adapter: wifi}, {to: "1.1.1.1", port: 443, proto: tcp, adapter: vpn}, {to: "10.8.0.1", port: 53, proto: udp, adapter: vpn},
			{to: "10.8.0.1", port: 53, proto: udp, adapter: wifi}, {to: "192.168.1.20", port: 445, proto: tcp, adapter: wifi}, {to: "2606:4700::1111", port: 443, proto: tcp, adapter: wifi},
			{to: "203.0.113.1", port: 51820, proto: udp, adapter: wifi, service: true}, {to: "255.255.255.255", port: 67, local: 68, proto: udp, adapter: wifi},
		} {
			if passes(both, p) != passes(plan, p) {
				t.Errorf("%s: %+v is decided otherwise with the kept rules", name, p)
			}
		}
	}
	// With all traffic in the VPN, a PC without the service reaches the service's own server, its router for an address, and the devices at home. Nothing else.
	floor := Floor(machine.RulesFor(all, true, false, true))
	for p, want := range map[packet]bool{
		{to: "1.1.1.1", port: 443, proto: tcp, adapter: wifi}: false, {to: "8.8.8.8", port: 53, proto: udp, adapter: wifi}: false, {to: "192.168.1.1", port: 53, proto: udp, adapter: wifi}: false,
		{to: "2606:4700::1111", port: 443, proto: tcp, adapter: wifi}: false, {to: "1.1.1.1", port: 443, proto: tcp, adapter: vpn}: false, // an adapter from before is nobody's
		{to: "1.1.1.1", port: 443, proto: tcp, adapter: wifi, in: true}:            false,
		{to: "203.0.113.1", port: 51820, proto: udp, adapter: wifi, service: true}: true, {to: "255.255.255.255", port: 67, local: 68, proto: udp, adapter: wifi}: true,
		{to: "192.168.1.20", port: 445, proto: tcp, adapter: wifi}: true, {to: "127.0.0.1", port: 80, proto: tcp, self: true}: true,
	} {
		if passes(floor, p) != want {
			t.Errorf("without the service: %+v passes: %v", p, !want)
		}
	}
	if Floor(machine.Rules{}) != nil {
		t.Error("a person who is not connected keeps rules")
	}
}
