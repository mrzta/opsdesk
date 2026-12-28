package root

import (
	"cmp"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
)

// The internal names: this server's and every device's by themselves ("auto"), and those added by hand ("manual").

var addressLike = regexp.MustCompile(`^[0-9a-fA-F:.]+$`)

// deviceRecords are the names of this server and of every device, in each domain that has them.
func (c *Call) deviceRecords() ([]record, error) {
	out := []record{}
	if c.zone == "" || c.vpnIP() == "" {
		return out, nil
	}
	devices, err := c.devices()
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	if host, _, _ = strings.Cut(strings.ToLower(host), "."); !validName(host) {
		host = "server"
	}
	devices = append(devices, device{Name: host, IP: c.vpnIP()}, device{Name: "opsdesk", IP: c.vpnIP()})
	for _, z := range append(c.extraZones(), extraZone{c.zone, true}) {
		for _, d := range devices {
			for kind, ip := range map[string]string{"A": d.IP, "AAAA": d.IP6} {
				if z.Devices && ip != "" {
					out = append(out, record{strings.ToLower(d.Name) + "." + z.Zone, ip, kind, "auto", d.Name})
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b record) int {
		return cmp.Or(cmp.Compare(a.Domain, b.Domain), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Answer, b.Answer))
	})
	return out, nil
}

func sameRecord(a, b record) bool { return a.Domain == b.Domain && a.Answer == b.Answer }

// drift is what the saved names lack, what they have too many, and the ones added by hand.
func drift(saved, want []record) (add, remove, manual []record) {
	add, remove, manual = []record{}, []record{}, []record{}
	auto := []record{}
	for _, r := range saved {
		switch {
		case r.Source != "auto":
			manual = append(manual, r)
			continue
		case !slices.ContainsFunc(want, func(w record) bool { return sameRecord(r, w) }):
			remove = append(remove, r)
		}
		auto = append(auto, r)
	}
	for _, w := range want {
		if !slices.ContainsFunc(auto, func(r record) bool { return sameRecord(r, w) }) {
			add = append(add, w)
		}
	}
	return add, remove, manual
}

// applyZone saves the names and tells the DNS server. When that fails, the old ones are back.
func (c *Call) applyZone(st *zoneState) error {
	return keepOld(c.loadZone(), c.saveZone, func() error {
		if err := c.saveZone(st); err != nil {
			return err
		}
		_, err := c.applyDNS(true)
		return err
	})
}

// reconcile makes the saved names those of the devices as they are now, and tells the DNS server.
func (c *Call) reconcile(force bool) (added, removed []record, err error) {
	want, err := c.deviceRecords()
	if err != nil {
		return nil, nil, err
	}
	st := c.loadZone()
	added, removed, manual := drift(st.Records, want)
	st.Records = append(manual, want...)
	if force || len(added)+len(removed) > 0 {
		return added, removed, c.applyZone(st)
	}
	return added, removed, c.saveZone(st)
}

func (c *Call) cmdZoneStatus([]string) error {
	want, err := c.deviceRecords()
	if err != nil {
		return err
	}
	st, dns := c.loadZone(), c.dnsServer()
	add, remove, _ := drift(st.Records, want)
	return c.answer(map[string]any{
		"zone": c.zone, "zones": append([]string{}, c.zones()...), "enabled": st.Enabled, "ready": dns["ready"], "server": dns,
		"records": st.Records, "drift": map[string]any{"add": add, "remove": remove}, "vpn_ip": c.vpnIP(),
	})
}

func (c *Call) needDNS() error {
	if c.dnsPID(0) == 0 {
		return die("the DNS service (opsdesk-vpn-dns.service) is not running; run: docker compose up -d")
	}
	return nil
}

// zoneOn is the saved names, for a command that needs them to be in use.
func (c *Call) zoneOn() (*zoneState, error) {
	st := c.loadZone()
	if !st.Enabled {
		return nil, die("internal DNS zone is not enabled")
	}
	return st, c.needDNS()
}

func (c *Call) cmdZoneEnable(args []string) error {
	opts, err := arguments(args, "zone")
	if err != nil {
		return err
	}
	old, st := c.loadZone(), c.loadZone()
	zone := strings.TrimRight(strings.ToLower(opts["zone"]), ".")
	switch {
	case zone != "" && !validZone(zone):
		return die("invalid zone %s (use a domain you control, like int.example.com)", quoted(zone))
	case zone != "" && c.zone != "" && zone != c.zone && st.Enabled:
		return die("internal names are on for %s; turn them off before changing the domain", c.zone)
	case zone == "" && c.zone == "":
		return die("zone-enable needs zone=<domain>")
	}
	if err := c.needDNS(); err != nil {
		return err
	}
	st.Enabled, st.Zone = true, cmp.Or(zone, c.zone)
	st.Extra = slices.DeleteFunc(st.Extra, func(z extraZone) bool { return z.Zone == st.Zone }) // it is the main one now
	var added, removed []record
	err = keepOld(old, c.saveZone, func() (err error) {
		if err = c.saveZone(st); err == nil {
			c.refreshZone()
			added, removed, err = c.reconcile(true)
		}
		return err
	})
	if err != nil {
		return err
	}
	return c.answer(map[string]any{"ok": true, "enabled": true, "added": added, "removed": removed})
}

func (c *Call) cmdZoneDisable([]string) error {
	st, err := c.zoneOn()
	if err != nil {
		return err
	}
	st.Enabled = false
	if err := c.applyZone(st); err != nil {
		return err
	}
	return c.answer(map[string]any{"ok": true, "enabled": false})
}

func (c *Call) cmdZoneReconcile([]string) error {
	if _, err := c.zoneOn(); err != nil {
		return err
	}
	added, removed, err := c.reconcile(false)
	if err != nil {
		return err
	}
	return c.answer(map[string]any{"ok": true, "added": added, "removed": removed})
}

// fullName is a name in one of the domains; a bare label is one in the main domain. label is what stands before the
// domain, "@" for the domain itself.
func (c *Call) fullName(text string) (name, label string, err error) {
	if err := c.needZone(); err != nil {
		return "", "", err
	}
	name = strings.TrimRight(strings.ToLower(strings.TrimSpace(text)), ".")
	zone := zoneOf(name, c.zones())
	if name != "" && name == zone {
		return name, "@", nil
	}
	if label = strings.TrimSuffix(name, "."+zone); !validName(label) {
		return "", "", die("invalid DNS name %s (use a single label like 'nas', or a name in one of your domains)", quoted(name))
	}
	return label + "." + cmp.Or(zone, c.zone), label, nil
}

func (c *Call) cmdZoneAdd(args []string) error {
	st, err := c.zoneOn()
	if err != nil {
		return err
	}
	opts, err := arguments(args, "name", "answer", "type")
	if err != nil {
		return err
	}
	answer, kind := opts["answer"], strings.ToUpper(opts["type"])
	if opts["name"] == "" || answer == "" {
		return die("zone-add needs name= and answer=")
	}
	if !slices.Contains([]string{"", "A", "AAAA", "CNAME"}, kind) {
		return die("type must be A, AAAA, or CNAME")
	}
	domain, label, err := c.fullName(opts["name"])
	if err != nil {
		return err
	}
	if kind == "CNAME" || kind == "" && !addressLike.MatchString(answer) {
		kind = "CNAME"
		answer, err = c.target(answer, zoneOf(domain, c.zones()))
	} else {
		kind, answer, err = c.privateAddress(kind, answer)
	}
	if err != nil {
		return err
	}
	for _, r := range st.Records {
		if r.Domain == domain && r.Source == "auto" {
			return die("OpsDesk already made %s for one of your devices. Choose another name", domain)
		}
		if r.Domain == domain && r.Answer == answer {
			return die("record already exists")
		}
	}
	devices, err := c.deviceRecords()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(devices, func(r record) bool { return r.Domain == domain }) {
		return die("OpsDesk already uses %s. Choose another name", domain)
	}
	st.Records = append(st.Records, record{domain, answer, kind, "manual", label})
	if err := c.applyZone(st); err != nil {
		return err
	}
	return c.answer(map[string]any{"ok": true, "record": map[string]any{"domain": domain, "answer": answer, "kind": kind}})
}

// target is the name another one stands for: one in our domains, or a bare label in the same domain.
func (c *Call) target(text, zone string) (string, error) {
	text = strings.TrimRight(strings.ToLower(text), ".")
	switch {
	case zoneOf(text, c.zones()) != "":
		return text, nil
	case strings.Contains(text, "."):
		return "", die("CNAME target must be inside %s", strings.Join(c.zones(), " or "))
	}
	name, _, err := c.fullName(text + "." + zone)
	return name, err
}

// privateAddress checks the address of a name added by hand, and says which kind of record it needs.
func (c *Call) privateAddress(kind, text string) (string, string, error) {
	ip, err := netip.ParseAddr(text)
	if kind == "" {
		if err != nil {
			return "", "", die("answer must be an IP address or a CNAME target inside the zone")
		}
		if kind = "A"; ip.Is6() {
			kind = "AAAA"
		}
	}
	switch {
	case kind == "AAAA" && c.server["SUBNET6"] == "":
		return "", "", die("AAAA records need an IPv6 network on the VPN")
	case err != nil || ip.Zone() != "":
		return "", "", die("bad IP address %s", quoted(text))
	case ip.Is4() && !private(ip):
		return "", "", die("manual A records must use a private IPv4 address")
	case ip.Is6() && kind == "A":
		return "", "", die("IPv6 is not enabled")
	case !private(ip):
		return "", "", die("manual AAAA records must use a private IPv6 address")
	}
	return kind, ip.String(), nil
}

func (c *Call) cmdZoneDelete(args []string) error {
	st, err := c.zoneOn()
	if err != nil {
		return err
	}
	opts, err := arguments(args, "name", "answer")
	if err != nil {
		return err
	}
	if opts["name"] == "" {
		return die("zone-delete needs name=")
	}
	domain, _, err := c.fullName(opts["name"])
	if err != nil {
		return err
	}
	i := slices.IndexFunc(st.Records, func(r record) bool {
		return r.Domain == domain && (opts["answer"] == "" || r.Answer == opts["answer"])
	})
	if i < 0 {
		return die("no managed manual record found for %s", domain)
	}
	gone := st.Records[i]
	if gone.Source == "auto" {
		return die("%s is managed automatically; disable the zone or remove the client instead", domain)
	}
	st.Records = slices.DeleteFunc(st.Records, func(r record) bool { return sameRecord(r, gone) && r.Source != "auto" })
	if err := c.applyZone(st); err != nil {
		return err
	}
	return c.answer(map[string]any{"ok": true, "deleted": gone})
}
