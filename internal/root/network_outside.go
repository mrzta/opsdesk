package root

import (
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// A phone has one tunnel with two ends: its exit node and this server. Everything it sends has its address at the exit, also
// what is for the networks here. So this server takes that address from this one device too, for what the device may reach here
// and for nothing else: no internet, no names.

// outside are those addresses, by device. One that could be anything else here does not count: the device then reaches only
// this server itself.
func (c *Call) outside(st *netState) map[string]string {
	out := map[string]string{}
	if len(st.Outside) == 0 {
		return out
	}
	taken := append(c.ownNetworks(), c.vpn(), netip.MustParsePrefix("198.18.0.0/15"))
	for _, l := range st.Links {
		for _, text := range append([]string{l.Address}, l.LANs...) {
			if n, ok := parseNet(text); ok {
				taken = append(taken, n)
			}
		}
	}
	all, _ := c.devices() // without them none counts
	for _, d := range all {
		n, ok := parseNet(st.Outside[d.Name])
		if ok && d.Enabled && d.IP != "" && slices.Contains(st.Direct, d.Name) && n.Addr().Is4() && n.IsSingleIP() && privateNet(n) &&
			!slices.ContainsFunc(taken, n.Overlaps) {
			out[d.Name] = n.Addr().String()
		}
	}
	return out
}

// withOutside adds them to a configuration for "wg syncconf".
func (c *Call) withOutside(conf string, out map[string]string) string {
	if len(out) == 0 {
		return conf
	}
	all, _ := c.devices()
	for _, d := range all {
		if out[d.Name] == "" || d.Pubkey == "" {
			continue
		}
		at := regexp.MustCompile(`(?m)^PublicKey\s*=\s*` + regexp.QuoteMeta(d.Pubkey) + `\n(?:(?:[^\[\n].*)?\n)*?AllowedIPs\s*=\s*.+`).FindStringIndex(conf)
		if at != nil {
			conf = conf[:at[1]] + ", " + out[d.Name] + "/32" + conf[at[1]:]
		}
	}
	return conf
}

// takenOutside are the addresses that are in use now: each has its route.
func (c *Call) takenOutside() map[string]bool {
	out := map[string]bool{}
	for _, r := range c.mainRoutes() {
		if r.Dev == c.iface && r.Protocol == "static" {
			out[r.Dst] = true
		}
	}
	return out
}

// applyOutside makes WireGuard and the routes take exactly these addresses. Before the firewall's rules are made it only takes
// away, and after them it adds: no address is ever taken without its rules.
func (p *netPlan) applyOutside(rulesThere bool) {
	have, kept, gone := p.takenOutside(), map[string]string{}, []string{}
	for device, ip := range p.out {
		if have[ip] || rulesThere {
			kept[device] = ip
		}
	}
	for ip := range have {
		if !slices.Contains(slices.Collect(maps.Values(kept)), ip) {
			gone = append(gone, ip)
		}
	}
	if p.err != nil || len(gone) == 0 && (!rulesThere || len(kept) == 0) {
		return
	}
	for _, ip := range gone {
		p.try("ip", "-4", "route", "del", ip, "dev", p.iface)
	}
	if p.err = p.syncWith(kept); p.err != nil {
		return
	}
	for _, device := range slices.Sorted(maps.Keys(kept)) {
		if ip := kept[device]; !have[ip] {
			p.ip("-4", "route", "replace", ip, "dev", p.iface, "proto", "static")
		}
	}
}

// outsideRules close these addresses for everything that no rule before let through. This server itself answers them: its page.
func (p *netPlan) outsideRules() (fwd, nat []string) {
	for _, device := range slices.Sorted(maps.Keys(p.out)) {
		from := "-s " + p.out[device]
		if p.st.LANAccess && p.lanCard() != "" {
			to := fmt.Sprintf(" -o %s -d %s ", p.lanCard(), p.st.LANSubnet)
			fwd, nat = append(fwd, from+" -i "+p.iface+to+"-j ACCEPT"), append(nat, from+to+"-j MASQUERADE")
		}
		if p.st.ClientToClient {
			fwd = append(fwd, strings.Replace(p.eachOther(), "-i", from+" -i", 1))
		}
		fwd = append(fwd, fmt.Sprintf("%s -i %s -d %s/32 -j RETURN", from, p.iface, p.vpnIP()), from+" -i "+p.iface+" -j DROP")
		nat = append(nat, from+" -o "+p.iface+" -j MASQUERADE") // another device answers this server
	}
	return fwd, nat
}
