package root

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// What dnsmasq reads. Nothing a person or a list wrote gets in here unchecked: a line more is another setting.

const exitPort = 10530 // and the slot, on the VPN address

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
		"# DNS for VPN clients, with ad blocking.",
		fmt.Sprintf("port=%d", port))
	if slot == 0 {
		add("listen-address=127.0.0.1")
	}
	if ip := c.vpnIP(); ip != "" {
		add("listen-address=" + ip)
	}
	// bind-dynamic: each address when it appears, as WireGuard may come up later.
	add("bind-dynamic", "no-resolv", "no-hosts", "no-poll", "domain-needed", "bogus-priv", "stop-dns-rebind", "rebind-localhost-ok")
	// "Does not exist" for this name tells Firefox to use the system's DNS instead of its own over HTTPS, unless the
	// person chose that.
	add("addn-hosts="+c.namesFile(), "servers-file="+c.endingFile()) // our own names, and whether anybody else may be asked for one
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
	add("conf-file=" + c.blocklistConf())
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
			out = append(out, u+"@"+card)
		}
	}
	return out
}

// renderBlocklist answers a blocked name and all below it here: 0.0.0.0 and :: for its addresses and "nothing" for the
// rest, never "does not exist". Windows takes that from the VPN as "ask my other networks" and waits about 11 seconds
// for their DNS servers, which a full tunnel blocks.
func (c *Call) renderBlocklist(st *dnsSettings, names []string) string {
	var out strings.Builder
	out.WriteString("# Ad blocking, from the lists in dns-settings.json (updated daily).\n")
	if !st.Blocking {
		out.WriteString("# Ad blocking is off.\n")
		return out.String()
	}
	allowed := func(d string) bool { return slices.Contains(st.Allow, d) }
	for _, d := range names {
		if itOrAbove(d, allowed) == "" {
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
