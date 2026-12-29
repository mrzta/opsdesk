package root

import (
	"cmp"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// DNS as the devices see it: what their profiles say and whether it answers. And which DNS this server itself asks.

var dnsCommands = map[string]command{
	"dns-status":        {run: (*Call).cmdDNSStatus},
	"dns-bypass-status": {run: (*Call).cmdDNSBypass},
	"server-dns-status": {run: (*Call).cmdOwnDNS},
}

var listenerRe = regexp.MustCompile(`users:\(\("([^"]+)"`)

func isAddress(text string) bool { _, err := netip.ParseAddr(text); return err == nil }

// givenDNS is the DNS that new devices get.
func (c *Call) givenDNS() []string {
	return slices.DeleteFunc([]string{c.server["DNS1"], c.server["DNS2"]}, func(s string) bool { return s == "" })
}

// profileDNS is what a device's profile says: its DNS servers and search domains, and whether everything goes
// through the VPN. stale: everything does, but its servers are not those that new devices get.
func (c *Call) profileDNS(name string) (dns []string, full, stale bool, err error) {
	allowed, err := c.profileList(name, "Peer", "AllowedIPs")
	if err != nil {
		return []string{}, false, false, err
	}
	listed, err := c.profileList(name, "Interface", "DNS")
	dns, full = append([]string{}, listed...), slices.Contains(allowed, "0.0.0.0/0")
	servers := slices.DeleteFunc(listed, func(d string) bool { return !isAddress(d) })
	given := c.givenDNS()
	return dns, full, full && len(given) > 0 && !slices.Equal(servers, given), err
}

func (c *Call) cmdDNSStatus([]string) error {
	all, _ := c.devices()
	full, split, count := []any{}, []any{}, 0
	for _, d := range all {
		dns, whole, stale, err := c.profileDNS(d.Name)
		switch {
		case err != nil:
		case whole:
			full = append(full, map[string]any{"name": d.Name, "dns": dns, "needs_update": stale})
		default:
			split = append(split, map[string]any{"name": d.Name, "dns": dns})
		}
		if stale {
			count++
		}
	}
	return c.answer(map[string]any{
		"dns1": c.server["DNS1"], "dns2": c.server["DNS2"], "clients": full, "split_clients": split, "needs_update_count": count,
	})
}

func (c *Call) cmdDNSBypass([]string) error {
	all, _ := c.devices()
	out := []any{}
	for _, d := range all {
		dns, full, _, _ := c.profileDNS(d.Name) // one without a profile is listed too
		out = append(out, map[string]any{
			"name": d.Name, "dns": dns, "full_tunnel": full, "via_server": slices.Contains(dns, c.vpnIP()),
		})
	}
	return c.answer(map[string]any{"dns_servers": c.givenDNS(), "clients": out})
}

// ---- this server's own DNS

func nameserver(line string) string {
	if f := strings.Fields(line); len(f) > 1 && f[0] == "nameserver" {
		return f[1]
	}
	return ""
}

func (c *Call) cmdOwnDNS([]string) error {
	servers, own := []string{}, ""
	for line := range strings.Lines(readText(c.Resolv)) {
		if s := nameserver(line); s != "" {
			servers = append(servers, s)
			if s == "127.0.0.1" || s == "::1" {
				own = cmp.Or(own, s)
			}
		}
	}
	a := c.dnsAnswers("127.0.0.1")
	detail := fmt.Sprintf("nameserver %s, and this server's DNS answers there", own)
	if !a.Reachable {
		detail = fmt.Sprintf("this server's DNS is not answering at 127.0.0.1:53 (%s)", a.Detail)
	} else if own == "" {
		detail = fmt.Sprintf("nameserver(s) %s are not this server's own DNS", cmp.Or(strings.Join(servers, ", "), "(none)"))
	}
	return c.answer(map[string]any{"nameservers": servers, "via_local": a.Reachable && own != "", "detail": detail})
}

// port53 is which programs listen on the port of DNS.
func (h *Helper) port53() []string {
	var out []string
	for _, kind := range []string{"-lnup", "-lntp"} {
		for _, m := range listenerRe.FindAllStringSubmatch(h.run("ss", "-H", kind, "sport", "=", ":53").out, -1) {
			if !slices.Contains(out, m[1]) {
				out = append(out, m[1])
			}
		}
	}
	return out
}
