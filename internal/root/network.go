package root

// The network: the firewall rules, who reaches the LAN and each other. Exit nodes are in network_links.go.

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

var networkCommands = map[string]command{
	"net-status":      {run: (*Call).cmdNetStatus},
	"net-apply":       {run: (*Call).cmdNetApply, changes: true},
	"net-test-host":   {run: (*Call).cmdNetTestHost},
	"net-adopt-c2c":   {run: (*Call).cmdNetAdoptC2C, changes: true},
	"client-allowed":  {run: (*Call).cmdClientAllowed, changes: true},
	"links-status":    {run: (*Call).cmdLinksStatus},
	"links-check":     {run: (*Call).cmdLinksCheck, changes: true},
	"link-set":        {run: (*Call).cmdLinkSet, changes: true},
	"exit-set":        {run: (*Call).cmdExitSet, changes: true},
	"exit-direct":     {run: (*Call).cmdExitDirect, changes: true},
	"provider-set":    {run: (*Call).cmdProviderSet, changes: true},
	"provider-remove": {run: (*Call).cmdProviderRemove, changes: true},
}

const (
	// Our own chains. Rules that Docker or a person made are left alone.
	fwdChain = "OPSDESK-FWD" // filter: what passes through this server
	natChain = "OPSDESK-NAT" // nat: what leaves with this server's address
	dnsChain = "OPSDESK-DNS" // nat: which DNS server a device's questions go to

	everything  = "0.0.0.0/0"
	answersOnly = " -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
)

var notInternet = []string{
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8",
	"198.18.0.0/15", "224.0.0.0/3",
}

// iptables is a command for a table ("" is the usual one). Its words are split at the spaces, so what goes into one was
// made or checked here.
func iptables(table, command string) []string {
	if table != "" {
		command = "-t " + table + " " + command
	}
	return strings.Fields("iptables " + command)
}

// try runs a command of this change that may fail. After one that may not and did, nothing more is done.
func (p *netPlan) try(argv ...string) result {
	if p.err != nil {
		return result{code: 1}
	}
	return p.run(argv...)
}

func (p *netPlan) must(what, stdin string, argv ...string) {
	if p.err != nil {
		return
	}
	if r := p.runFor(time.Minute, stdin, argv...); r.code != 0 {
		p.err = die("%s failed: %s", what, r.why())
	}
}

func (p *netPlan) ipt(table, command string) {
	p.must("iptables "+command, "", iptables(table, command)...)
}

// atTop puts a rule first in a chain that is not ours, unless it is there.
func (p *netPlan) atTop(table, chain, rule string) {
	if p.try(iptables(table, "-C "+chain+" "+rule)...).code != 0 {
		p.ipt(table, "-I "+chain+" 1 "+rule)
	}
}

// setChain makes a chain hold exactly these rules. In one step, so that devices are never without them; where that is
// refused, the new ones go in above the old.
func (p *netPlan) setChain(table, chain string, rules []string) {
	text := fmt.Sprintf("*%s\n:%s - [0:0]\n", table, chain)
	for _, r := range rules {
		text += "-A " + chain + " " + r + "\n"
	}
	if p.err != nil || p.runFor(time.Minute, text+"COMMIT\n", "iptables-restore", "--noflush", "--wait").code == 0 {
		return
	}
	old := strings.Count("\n"+p.run(iptables(table, "-S "+chain)...).out, "\n-A ")
	for i, r := range rules {
		p.ipt(table, fmt.Sprintf("-I %s %d %s", chain, i+1, r))
	}
	for range old {
		p.ipt(table, fmt.Sprintf("-D %s %d", chain, len(rules)+1))
	}
}

// forget ends what the kernel remembers of the connections from an address or network, so that they start again the
// new way instead of hanging on the old one. It fails when there were none.
func (p *netPlan) forget(source string, more ...string) {
	p.try(append([]string{"conntrack", "-D", "-s", source}, more...)...)
}

func (c *Call) eachOther() string { return "-i " + c.iface + " -o " + c.iface + " -j ACCEPT" }

// rules are what our chains hold.
func (p *netPlan) rules() (fwd, nat, dns []string) {
	vpn, card, ways := p.vpn(), p.lanCard(), slices.Sorted(maps.Keys(p.ways))
	for _, device := range ways {
		if slices.Contains(p.st.Direct, device) { // it asks at its exit; here also when the DNS rules below are not there
			for _, proto := range []string{"udp", "tcp"} {
				fwd = append(fwd, fmt.Sprintf("-s %s -i %s -p %s --dport 53 -j DROP", p.devices[device].IP, p.iface, proto))
			}
		}
	}
	for _, l := range p.links {
		to, from := "-i "+p.iface+" -o "+l.card(), "-i "+l.card()
		for _, lan := range l.LANs {
			if _, err := privateCIDR(lan); err != nil {
				p.err = err
			}
			fwd = append(fwd, fmt.Sprintf("%s -s %s -d %s -j ACCEPT", to, vpn, lan))
		}
		for _, device := range ways {
			if l.Exit && p.ways[device] == l.Slot {
				fwd = append(fwd, to+" -s "+p.devices[device].IP+" -j ACCEPT")
			}
		}
		fwd = append(fwd, to+" -j DROP", from+" -o "+p.iface+answersOnly, from+" -j DROP") // the first: a device that just left it
		nat = append(nat, "-o "+l.card()+" -j MASQUERADE")
	}
	if card != "" && vpn.IsValid() {
		out, back := fmt.Sprintf("-s %s -i %s -o %s", vpn, p.iface, card), fmt.Sprintf("-i %s -o %s -d %s", card, p.iface, vpn)
		// Whatever the routes say, a device with an exit has no internet from here. After a start its routes are not there
		// yet, and they do not come at all when a link can't be made.
		if len(ways) > 0 {
			for _, n := range notInternet {
				fwd = append(fwd, out+" -d "+n+" -j ACCEPT")
			}
		}
		for _, device := range ways {
			fwd = append(fwd, fmt.Sprintf("-s %s -i %s -o %s -j DROP", p.devices[device].IP, p.iface, card))
		}
		fwd = append(fwd, out+" -j ACCEPT", back+answersOnly)
		nat = append(nat, fmt.Sprintf("-s %s -o %s -j MASQUERADE", vpn, card))
		if p.st.LANAccess {
			fwd = append(fwd, out+" -d "+p.st.LANSubnet+" -j ACCEPT", back+answersOnly)
			nat = append(nat, fmt.Sprintf("-s %s -o %s -d %s -j MASQUERADE", vpn, card, p.st.LANSubnet))
		}
	}
	if p.st.ClientToClient {
		fwd = append(fwd, p.eachOther())
	}
	if !vpn.IsValid() || !p.dnsOn() {
		return fwd, nat, nil
	}
	// Every device gets this server's DNS, whichever public DNS server it asks. One that goes out through an exit gets
	// the DNS that asks through that exit. A DNS server in a LAN, on a node or on another device keeps working.
	to := func(port int, from string) (out []string) {
		for _, proto := range []string{"udp", "tcp"} {
			out = append(out, fmt.Sprintf("-i %s %s-p %s --dport 53 -j DNAT --to-destination %s:%d", p.iface, from, proto, p.vpnIP(), port))
		}
		return out
	}
	var public []string
	for _, device := range ways {
		port, from := exitPort+p.ways[device], "-s "+p.devices[device].IP+" "
		dns = append(dns, to(port, from+"-d "+p.vpnIP()+" ")...)
		public = append(public, to(port, from)...)
	}
	for _, n := range append([]string{vpn.String()}, notInternet...) {
		dns = append(dns, "-d "+n+" -j RETURN")
	}
	return fwd, nat, slices.Concat(dns, public, to(53, ""))
}

// applyNetwork makes the firewall, the links and the routes what st says. Doing it twice changes nothing.
func (c *Call) applyNetwork(st *netState) error {
	// Without forwarding the tunnel comes up, but devices reach nothing behind this server.
	forward := filepath.Join(c.Sys, "net", "ipv4", "ip_forward")
	if strings.TrimSpace(readText(forward)) == "0" && os.WriteFile(forward, []byte("1\n"), 0o644) == nil { //nolint:gosec // the kernel's own
		c.actionLog("-", "-", "ip_forward=0 found; switched on")
	}
	if st.LANAccess {
		if c.lanCard() == "" {
			return die("LAN access needs LAN_INTERFACE in %s", c.serverConf())
		}
		if _, err := privateCIDR(st.LANSubnet); err != nil {
			return err
		}
	}
	p, err := c.planNet(st)
	if err = cmp.Or(c.netIntact(), err); err != nil {
		return err
	}
	fwd, nat, dns := p.rules()
	first := "DOCKER-USER" // Docker drops what passes between devices, unless it is let through there
	if p.try(iptables("", "-S "+first)...).code != 0 {
		first = "FORWARD"
	}
	p.try(iptables("", "-N "+fwdChain)...) // they may be there
	p.try(iptables("nat", "-N "+natChain)...)
	p.try(iptables("nat", "-N "+dnsChain)...)
	// The order keeps a device's internet and its DNS on the same way out. First the filter: it closes the exit a
	// device leaves. Then its DNS moves, to a dnsmasq that already runs. Its internet follows last.
	p.setChain("filter", fwdChain, fwd)
	p.setChain("nat", natChain, nat)
	p.atTop("", first, "-j "+fwdChain)
	if len(st.Direct) > 0 {
		p.atTop("", "INPUT", "-i "+p.iface+" -j "+fwdChain)
	}
	p.atTop("nat", "POSTROUTING", "-j "+natChain)
	if p.err != nil {
		return p.err
	}
	p.applyLinks()
	// Each step is done, also when one before it failed: a device whose link or DNS can't be made must not get this
	// server's instead.
	broken := cmp.Or(p.err, c.applyExitDNS(st))
	p.err = nil
	p.moveDNS(dns)
	moved := p.err
	p.err = nil
	p.applyExits()
	if moved == nil {
		p.try(iptables("", "-D FORWARD "+p.held())...)
	}
	return cmp.Or(broken, moved, p.err)
}

// held is the rule that StartWireGuard puts in until this is through.
func (c *Call) held() string { return "-i " + c.iface + " -j DROP" }

func (p *netPlan) moveDNS(rules []string) {
	shown := func() string { return p.try(iptables("nat", "-S "+dnsChain)...).out }
	before := shown()
	p.setChain("nat", dnsChain, rules)
	p.atTop("nat", "PREROUTING", "-j "+dnsChain)
	if shown() != before { // a known lookup keeps going to its old server
		p.forget(p.vpn().String(), "-p", "udp", "--dport", "53")
		p.forget(p.vpn().String(), "-p", "tcp", "--dport", "53")
	}
}

// changeNet saves a state and applies it, whole: when that fails, the old one is put back. with is what else belongs to
// the change, and applies it at the right moment.
func (c *Call) changeNet(st *netState, with func(apply func() error) error) error {
	if with == nil {
		with = func(apply func() error) error { return apply() }
	}
	old := c.loadNet()
	err := keepOld(old, c.saveNet, func() error {
		if err := c.saveNet(st); err != nil {
			return err
		}
		return with(func() error { return c.applyNetwork(st) })
	})
	if err != nil {
		if e := c.applyNetwork(old); e != nil {
			c.actionLog("-", "-", fmt.Sprintf("the network rules before the failed change could not be put back: %v", e))
		}
	}
	return err
}

// parseNet reads a network, or one address, as a person writes it.
func parseNet(text string) (netip.Prefix, bool) {
	text = strings.TrimSpace(text)
	if a, err := netip.ParseAddr(text); err == nil {
		return one(a), true
	}
	p, err := netip.ParsePrefix(text)
	return p.Masked(), err == nil
}

func privateCIDR(text string) (netip.Prefix, error) {
	p, ok := parseNet(text)
	if !ok {
		return p, die("bad LAN subnet %s (want a CIDR like 192.168.0.0/24)", quoted(text))
	}
	if !p.Addr().Is4() || !privateNet(p) || p.Bits() < 8 || p.Bits() > 30 {
		return p, die("LAN subnet %s must be a private IPv4 CIDR (/8-/30)", quoted(text))
	}
	return p, nil
}

// splitDevice is a device that sends only some networks through the VPN.
type splitDevice struct {
	Name    string `json:"name"`
	HasLAN  bool   `json:"has_lan"`
	Allowed string `json:"allowed"`
}

func (c *Call) splitDevices(lan string) []splitDevice {
	out := []splitDevice{}
	all, _ := c.devices()
	for _, d := range all {
		if nets, err := c.profileList(d.Name, "Peer", "AllowedIPs"); err == nil && !slices.Contains(nets, everything) {
			out = append(out, splitDevice{d.Name, slices.Contains(nets, lan), strings.Join(nets, ", ")})
		}
	}
	return out
}

// saveAllowed makes a profile send these networks through the VPN. old: what it says now, nil when it says nothing.
func (c *Call) saveAllowed(name string, old, nets []string) (changed bool, err error) {
	switch {
	case slices.Equal(old, nets):
		return false, nil
	case len(nets) == 0:
		return false, die("%s: removing the LAN subnet would leave no AllowedIPs", name)
	case old == nil:
		return false, die("%s.conf: no AllowedIPs line in [Peer]", name)
	}
	return true, c.saveProfile(name, setLine(readText(c.profile(name)), "Peer", "AllowedIPs", strings.Join(nets, ", ")))
}

// setLAN gives a split device's profile the LAN, or takes it away; the network that was the LAN before goes.
func (c *Call) setLAN(name, lan, before string, on bool) (changed bool, err error) {
	old, err := c.profileList(name, "Peer", "AllowedIPs")
	switch {
	case err != nil:
		return false, err
	case !regular(c.profile(name)):
		return false, die("refusing symlink")
	case slices.Contains(old, everything):
		return false, die("%s is a full-tunnel client; LAN access does not apply", name)
	}
	nets := slices.DeleteFunc(slices.Clone(old), func(n string) bool { return n == lan || n == before })
	if on {
		nets = append(nets, lan)
	}
	return c.saveAllowed(name, old, nets)
}

// cmdClientAllowed makes the saved profile say what the machine really uses: NAME NET[,NET...]
func (c *Call) cmdClientAllowed(args []string) error {
	if len(args) != 2 || !validName(args[0]) {
		return die("usage: client-allowed NAME NET[,NET...]")
	}
	if strings.Contains(args[1], "%") {
		return die("bad network: an address with a %% sign is not accepted")
	}
	nets := []string{}
	for text := range strings.SplitSeq(args[1], ",") {
		if text = strings.TrimSpace(text); text == "" {
			continue
		}
		p, ok := parseNet(text)
		if !ok {
			return die("bad network: %s does not appear to be an IPv4 or IPv6 network", quoted(text))
		}
		nets = append(nets, p.String())
	}
	if len(nets) == 0 {
		return die("no networks given")
	}
	if !regular(c.profile(args[0])) {
		return die("no such client")
	}
	old, err := c.profileList(args[0], "Peer", "AllowedIPs")
	if err != nil {
		return err
	}
	changed, err := c.saveAllowed(args[0], old, nets)
	if err != nil {
		return err
	}
	return c.answer(map[string]any{"changed": changed, "allowed": nets})
}

func (c *Call) netStatus() map[string]any {
	st, source := c.loadNet(), "off"
	if c.handmade().MatchString(readText(c.wgConf())) {
		source = "wg0.conf"
	}
	if st.ClientToClient && c.run(iptables("", "-C "+fwdChain+" "+c.eachOther())...).code == 0 {
		source = "app"
	}
	return map[string]any{
		"lan_access": st.LANAccess, "lan_subnet": st.LANSubnet, "default_lan_subnet": c.privateLAN(),
		"client_to_client": st.ClientToClient || source != "off", "c2c_source": source, // whose rule it is
		"lan_dev": c.lanCard(), "lan_ip": c.lanAddress(), "wg_subnet": c.vpn(), "split_clients": c.splitDevices(st.LANSubnet),
	}
}

func (c *Call) cmdNetStatus([]string) error { return c.answer(c.netStatus()) }

func (st *netState) String() string {
	word := map[bool]string{true: "on", false: "off"}
	return fmt.Sprintf("lan=%s(%s) c2c=%s", word[st.LANAccess], cmp.Or(st.LANSubnet, "-"), word[st.ClientToClient])
}

// cmdNetApply takes lan=on|off, c2c=on|off, lan_subnet=NET and client=NAME, once for each split device that gets the
// LAN; with clients=exact the others lose it.
func (c *Call) cmdNetApply(args []string) error {
	before, st := c.loadNet(), c.loadNet()
	var chosen, names []string
	exact, lanGiven := false, false
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		switch {
		case !ok:
			return die("bad net-apply argument %s (want key=value)", quoted(a))
		case (k == "lan" || k == "c2c") && v != "on" && v != "off":
			return die("%s must be on or off", k)
		case k == "lan":
			st.LANAccess, lanGiven = v == "on", true
		case k == "c2c":
			st.ClientToClient = v == "on"
		case k == "lan_subnet":
			p, err := privateCIDR(v)
			if err != nil {
				return err
			}
			if p.Overlaps(c.vpn()) {
				return die("This overlaps the VPN network %s; devices could not tell them apart.", c.vpn())
			}
			st.LANSubnet = p.String()
		case k == "client" && !validName(v):
			return die("invalid client name %s", quoted(v))
		case k == "client":
			chosen = append(chosen, v)
		case k == "clients" && v != "exact":
			return die("clients must be exact")
		case k == "clients":
			exact = true
		default:
			return die("unknown net-apply key %s", quoted(k))
		}
	}
	if st.LANAccess && st.LANSubnet == "" {
		return die("this server has no private network of its own, so there is no LAN to reach")
	}
	// A new LAN replaces the old one in the profiles that had it, or it would stay for good.
	was := ""
	if before.LANAccess && before.LANSubnet != st.LANSubnet {
		was = before.LANSubnet
	}
	for _, d := range c.splitDevices(was) {
		if st.LANAccess && !exact {
			if d.HasLAN && !slices.Contains(chosen, d.Name) {
				chosen = append(chosen, d.Name)
			}
		} else if st.LANAccess || lanGiven {
			names = append(names, d.Name)
		}
	}
	if st.LANAccess && !exact {
		names = chosen
	}
	changed := []string{}
	err := c.changeNet(st, func(apply func() error) error {
		for _, name := range names {
			did, err := c.setLAN(name, st.LANSubnet, was, st.LANAccess && slices.Contains(chosen, name))
			if err != nil {
				return err
			}
			if did {
				changed = append(changed, name)
			}
		}
		return apply()
	})
	if err != nil {
		return err
	}
	c.actionLog(before.String(), st.String(), "clients="+cmp.Or(strings.Join(changed, ","), "-"))
	out := map[string]any{"ok": true, "before": before.String(), "after": st.String(), "clients_changed": changed}
	now := c.netStatus()
	for _, k := range []string{"lan_access", "lan_subnet", "client_to_client", "c2c_source", "split_clients"} {
		out[k] = now[k]
	}
	return c.answer(out)
}

// cmdNetTestHost says whether a machine in the LAN answers: HOST PORT
func (c *Call) cmdNetTestHost(args []string) error {
	if len(args) != 2 {
		return die("usage: net-test-host HOST PORT")
	}
	if !validPort(args[1]) {
		return die("bad port %s (want 1-65535)", quoted(args[1]))
	}
	host, err := netip.ParseAddr(args[0])
	if err != nil || !host.Is4() {
		return die("bad host %s (want an IPv4 address)", quoted(args[0]))
	}
	lan, err := netip.ParsePrefix(c.loadNet().LANSubnet)
	if err != nil {
		lan = c.cardAddress(c.lanCard()).Masked()
	}
	if lan.IsValid() && !lan.Contains(host) {
		return die("%s is outside the LAN subnet %s", host, lan)
	}
	began := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host.String(), args[1]), 3*time.Second)
	detail := fmt.Sprintf("connected in %d ms", time.Since(began).Milliseconds())
	if err == nil {
		_ = conn.Close()
	} else {
		why := err
		for errors.Unwrap(why) != nil {
			why = errors.Unwrap(why)
		}
		detail = "unreachable: " + why.Error()
	}
	return c.answer(map[string]any{"host": host, "port": atoi(args[1]), "reachable": err == nil, "detail": detail})
}

// handmade finds the lines in <iface>.conf with which somebody let devices reach each other.
func (c *Call) handmade() *regexp.Regexp {
	return regexp.MustCompile(strings.ReplaceAll(fmt.Sprintf(
		`(?m)^ *(PostUp *= *iptables +-I|PostDown *= *iptables +-D) +DOCKER-USER +-i +%s +-o +%[1]s +-j +ACCEPT *(\n|\z)`,
		regexp.QuoteMeta(c.iface)), " ", `[ \t]`))
}

// cmdNetAdoptC2C makes that rule one of ours.
func (c *Call) cmdNetAdoptC2C([]string) error {
	path, handmade := c.wgConf(), c.handmade()
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	text := readText(path)
	lines := len(handmade.FindAllString(text, -1))
	if lines == 0 {
		return die("no hand-made DOCKER-USER client-to-client lines in %s", path)
	}
	backup := path + time.Now().Format(".bak-20060102-150405")
	if err := writeNew(backup, text, info.Mode()); err != nil {
		return err
	}
	saved, before, st := filepath.Base(backup), c.loadNet(), c.loadNet()
	st.ClientToClient = true
	err = c.changeNet(st, func(apply func() error) error {
		if err := apply(); err != nil {
			return err
		}
		if err := writeOver(path, handmade.ReplaceAllString(text, "")); err != nil {
			return err
		}
		if r := c.run("wg-quick", "strip", c.iface); r.code != 0 {
			return die("wg-quick strip failed: %s", r.why())
		}
		return nil
	})
	if err != nil {
		_ = writeOver(path, text)
		return die("adopt failed (%v); wg0.conf restored from %s", err, saved)
	}
	c.run(iptables("", "-D DOCKER-USER "+c.eachOther())...) // what PostUp made is in the kernel still; ours does the same now
	c.actionLog(before.String(), st.String(), "adopt backup="+saved)
	return c.answer(map[string]any{"ok": true, "backup": saved, "removed_lines": lines, "client_to_client": true, "c2c_source": "app"})
}
