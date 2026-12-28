package root

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// What dnsmasq reads. Nothing a person or a list wrote gets in here unchecked: a line more is another setting.

const exitPort = 10530 // and the slot, on the VPN address

func (h *Helper) zoneConf() string      { return filepath.Join(h.dnsDir(), "zone.conf") }
func (h *Helper) blocklistConf() string { return filepath.Join(h.dnsDir(), "blocklist.conf") }
func (h *Helper) queryLog() string      { return filepath.Join(h.dnsRun(), "queries.log") }

// renderDNS is dnsmasq's settings; with a slot, those of the one that asks through that exit.
func (c *Call) renderDNS(st *dnsSettings, slot int) string {
	var out strings.Builder
	add := func(lines ...string) { out.WriteString(strings.Join(lines, "\n") + "\n") }
	port, cache, upstreams := 53, 10000, st.Upstreams
	_, pidFile := c.dnsFiles(slot)
	if slot > 0 {
		port, cache, upstreams = exitPort+slot, 1000, exitUpstreams(st.Upstreams, (&link{Slot: slot}).card())
	}
	add("# Written by OpsDesk VPN (opsdesk-vpn-helper); changes here are overwritten.",
		"# DNS for VPN clients: internal names and ad blocking. Edit them on the DNS page.",
		fmt.Sprintf("port=%d", port))
	if slot == 0 {
		add("listen-address=127.0.0.1")
	}
	if ip := c.vpnIP(); ip != "" {
		add("listen-address=" + ip)
	}
	// bind-dynamic: each address when it appears, as WireGuard may come up later.
	add("bind-dynamic", "no-resolv", "no-hosts", "no-poll", "domain-needed", "bogus-priv", "stop-dns-rebind", "rebind-localhost-ok")
	for _, zone := range c.zones() {
		add("rebind-domain-ok=/" + zone + "/")
	}
	// "Does not exist" for this name tells Firefox to use the system's DNS instead of its own over HTTPS, unless the
	// person chose that.
	add("local=/use-application-dns.net/",
		fmt.Sprintf("cache-size=%d", cache),
		"local-ttl=60",
		"pid-file="+pidFile,
		"log-queries",
		"log-facility="+c.queryLog()) // counted and emptied each minute
	for _, u := range upstreams {
		add("server=" + u)
	}
	if len(upstreams) > 1 {
		add("all-servers") // the first answer counts, so one slow or lossy server makes nobody wait
	}
	add("conf-file="+c.zoneConf(), "conf-file="+c.blocklistConf())
	return out.String()
}

// exitUpstreams are the servers an exit's DNS asks: the public ones through its link. Someone's own server is asked
// from here, where it is. A link carries only IPv4, so a public IPv6 server is left out: it could only be asked from
// here.
func exitUpstreams(upstreams []string, card string) []string {
	var out []string
	for _, u := range upstreams {
		if ownServer(u) {
			out = append(out, u)
		} else if !strings.Contains(u, ":") {
			out = append(out, u)
			_ = card
		}
	}
	return out
}

// renderZone is the internal names. In these domains a name that is not here does not exist: it is never asked elsewhere.
func (c *Call) renderZone() string {
	st, zones := c.loadZone(), c.zones()
	names := strings.Join(zones, ", ")
	if names == "" {
		names = "no zone set"
	}
	out := []string{fmt.Sprintf("# Internal names (%s), from %s.", names, c.zoneFile())}
	if !st.Enabled || c.zone == "" {
		return out[0] + "\n# The internal DNS zone is off.\n"
	}
	for _, zone := range zones {
		out = append(out, "local=/"+zone+"/")
	}
	var hosts, aliases []string
	addresses := map[string][]string{}
	for _, r := range st.Records {
		name := dnsDomain(r.Domain)
		if name == "" || zoneOf(name, zones) == "" {
			continue
		}
		if r.Kind == "CNAME" {
			if target := dnsDomain(r.Answer); target != "" {
				aliases = append(aliases, "cname="+name+","+target)
			}
		} else if a, err := netip.ParseAddr(r.Answer); err == nil && a.Zone() == "" {
			addresses[name] = append(addresses[name], a.String())
		}
	}
	for name, list := range addresses {
		slices.Sort(list)
		hosts = append(hosts, "host-record="+name+","+strings.Join(slices.Compact(list), ","))
	}
	slices.Sort(hosts)
	slices.Sort(aliases)
	return strings.Join(slices.Concat(out, hosts, aliases), "\n") + "\n"
}

// renderBlocklist answers a blocked name and all below it here: 0.0.0.0 and :: for its addresses and "nothing" for the
// rest, never "does not exist". Windows takes that from the VPN as "ask my other networks" and waits about 11 seconds
// for their DNS servers, which a full tunnel blocks.
func (c *Call) renderBlocklist(st *dnsSettings, names []string) string {
	var out strings.Builder
	out.WriteString("# Ad blocking, from the lists on the DNS page (updated daily).\n")
	if !st.Blocking {
		out.WriteString("# Ad blocking is off.\n")
		return out.String()
	}
	if st.paused() {
		fmt.Fprintf(&out, "# Ad blocking is paused until %d.\n", st.PausedUntil)
		return out.String()
	}
	allowed := func(d string) bool { return slices.Contains(st.Allow, d) }
	for zones := c.zones(); len(names) > 0; names = names[1:] {
		if d := names[0]; zoneOf(d, zones) == "" && itOrAbove(d, allowed) == "" {
			out.WriteString("local=/" + d + "/\naddress=/" + d + "/#\n")
		}
	}
	for _, d := range slices.Sorted(slices.Values(st.Allow)) { // it can be below a blocked one
		out.WriteString("server=/" + d + "/#\n")
	}
	return out.String()
}

var dnsDomainRe = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,62}$`)

// dnsDomain is a domain name in small letters, or "" when the text is none.
func dnsDomain(text string) string {
	d := strings.TrimPrefix(strings.TrimRight(strings.ToLower(strings.TrimSpace(text)), "."), "*.")
	if len(d) > 253 || !dnsDomainRe.MatchString(d) {
		return ""
	}
	return d
}

// itOrAbove is the name or the first domain above it that is in a list, or "".
func itOrAbove(name string, listed func(string) bool) string {
	for name != "" && !listed(name) {
		_, name, _ = strings.Cut(name, ".")
	}
	return name
}
