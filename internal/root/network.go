package root

// The network: the firewall rules, who reaches the LAN and each other. Exit nodes are in network_links.go.

import (
	"cmp"
	"fmt"
	"maps"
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
	"names-set":       {run: (*Call).cmdNamesSet, changes: true},
	"net-apply":       {run: (*Call).cmdNetApply, changes: true},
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

// first keeps a jump of ours the very first rule of a chain, also when somebody put one above it. There is never a moment without it.
func (p *netPlan) first(chain, rule string) {
	at, line := 0, 0
	for text := range strings.Lines(p.try(iptables("", "-S "+chain)...).out) {
		if one, is := strings.CutPrefix(strings.TrimSpace(text), "-A "+chain+" "); is {
			if line++; one == rule && at == 0 {
				at = line
			}
		}
	}
	if at == 1 {
		return
	}
	if p.ipt("", "-I "+chain+" 1 "+rule); at > 1 {
		p.ipt("", fmt.Sprintf("-D %s %d", chain, at+1))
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

// noNames are the addresses whose names are not looked up here: devices that ask at their own exit, and new keys that are
// tried for a device with an exit.
func (p *netPlan) noNames() []string {
	out := slices.Clone(p.spare)
	for _, device := range slices.Sorted(maps.Keys(p.ways)) {
		if slices.Contains(p.st.Direct, device) {
			out = append(out, p.devices[device].IP)
		}
		if ip := p.out[device]; ip != "" {
			out = append(out, ip)
		}
	}
	return out
}

// reachedBy is who may use the LANs of a node: the whole VPN, or the addresses of the devices it is for.
func (p *netPlan) reachedBy(l *link) (from []string) {
	if l.For == nil {
		return append([]string{p.vpn().String()}, slices.Sorted(maps.Values(p.out))...)
	}
	for _, name := range l.For {
		if d, ok := p.devices[name]; ok && d.IP != "" {
			from = append(from, d.IP)
		}
		if ip := p.out[name]; ip != "" {
			from = append(from, ip)
		}
	}
	return from
}

// rules are what our chains hold.
func (p *netPlan) rules() (fwd, nat, dns []string) {
	vpn, card, ways := p.vpn(), p.lanCard(), slices.Sorted(maps.Keys(p.ways))
	for _, ip := range p.noNames() {
		for _, proto := range []string{"udp", "tcp"} {
			fwd = append(fwd, fmt.Sprintf("-s %s -i %s -p %s --dport 53 -j DROP", ip, p.iface, proto))
		}
	}
	for _, l := range p.links {
		to, from := "-i "+p.iface+" -o "+l.card(), "-i "+l.card()
		for _, lan := range l.LANs {
			if _, err := privateCIDR(lan); err != nil {
				p.err = err
			}
			fwd = append(fwd, p.notBehind(l, lan)...)
			for _, from := range p.reachedBy(l) {
				fwd = append(fwd, fmt.Sprintf("%s -s %s -d %s -j ACCEPT", to, from, lan))
			}
		}
		for _, device := range ways {
			if l.Exit && p.ways[device] == l.Slot {
				if l.Provider == "" { // what is at home there, too
					for _, n := range notInternet {
						fwd = append(fwd, p.notFor(device, l, n)...)
					}
				}
				fwd = append(fwd, to+" -s "+p.devices[device].IP+" -j ACCEPT")
			}
		}
		fwd = append(fwd, to+" -j DROP", from+" -o "+p.iface+answersOnly, from+" -j DROP") // the first: a device that just left it
		nat = append(nat, "-o "+l.card()+" -j MASQUERADE")
	}
	if card != "" && vpn.IsValid() {
		out, back := fmt.Sprintf("-s %s -i %s -o %s", vpn, p.iface, card), fmt.Sprintf("-i %s -o %s -d %s", card, p.iface, vpn)
		// The network of this server itself, and what a hosting company answers at 169.254.169.254, only when that is on.
		does := map[bool]string{true: " -j ACCEPT", false: " -j DROP"}[p.st.LANAccess]
		if host := hostAddress(); host.IsValid() { // the page, at the address that people know
			for _, port := range pagePorts() {
				fwd = append(fwd, fmt.Sprintf("%s -d %s/32 -p tcp --dport %s -j ACCEPT", out, host.Addr(), port))
			}
		}
		fwd = append(fwd, p.notHome(card)...)
		for _, n := range notInternet {
			fwd = append(fwd, out+" -d "+n+does)
		}
		// Whatever the routes say, a device with an exit has no internet from here. After a start its routes are not there
		// yet, and they do not come at all when a link can't be made.
		closed := slices.Clone(p.spare)
		for _, device := range ways {
			closed = append(closed, p.devices[device].IP)
		}
		for _, ip := range closed {
			fwd = append(fwd, fmt.Sprintf("-s %s -i %s -o %s -j DROP", ip, p.iface, card))
		}
		fwd = append(fwd, out+" -j ACCEPT", back+answersOnly)
		nat = append(nat, fmt.Sprintf("-s %s -o %s -j MASQUERADE", vpn, card))
		if p.st.LANAccess {
			fwd = append(fwd, out+" -d "+p.st.LANSubnet+" -j ACCEPT", back+answersOnly)
			nat = append(nat, fmt.Sprintf("-s %s -o %s -d %s -j MASQUERADE", vpn, card, p.st.LANSubnet))
		}
	}
	fwd = append(fwd, p.between()...)
	closed, hidden := p.outsideRules()
	fwd, nat = append(fwd, closed...), append(nat, hidden...)
	fwd = append(fwd, p.nothingElse()...)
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
	for _, device := range slices.Compact(slices.Sorted(slices.Values(slices.Concat(p.here(), ways)))) {
		port, from := p.dnsPort(device), "-s "+p.devices[device].IP+" "
		if port == 53 {
			continue
		}
		dns = append(dns, to(port, from+"-d "+p.vpnIP()+" ")...)
		public = append(public, to(port, from)...)
		if ip := p.trying[device]; ip != "" && p.hides(device) {
			public = append(public, to(port, "-s "+ip+" ")...)
			dns = append(dns, to(port, "-s "+ip+" -d "+p.vpnIP()+" ")...)
		}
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
	p.applyOutside(false)
	p.try(iptables("", "-N "+fwdChain)...) // they may be there
	p.try(iptables("", "-N "+inChain)...)
	p.try(iptables("nat", "-N "+natChain)...)
	p.try(iptables("nat", "-N "+dnsChain)...)
	// The order keeps a device's internet and its DNS on the same way out. First the filter: it closes the exit a
	// device leaves. Then its DNS moves, to a dnsmasq that already runs. Its internet follows last.
	rules := func() string { return p.try(iptables("", "-S "+fwdChain)...).out }
	before := rules()
	p.setChain("filter", fwdChain, fwd)
	if after := rules(); after != before && p.vpn().IsValid() {
		p.endOld(before, after)
	}
	p.setChain("nat", natChain, nat)
	p.first(first, "-j "+fwdChain)
	in := p.inside()
	if p.setChain("filter", inChain, in); len(in) > 0 {
		p.first("INPUT", "-i "+p.iface+" -j "+inChain)
	}
	p.try(iptables("", "-D INPUT -i "+p.iface+" -j "+fwdChain)...) // of versions up to 4.9
	p.applySix()
	p.atTop("nat", "POSTROUTING", "-j "+natChain)
	if p.err != nil {
		return p.err
	}
	p.applyOutside(true)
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

// held is the rule that lets nothing from the VPN pass before all of this is there.
func (c *Call) held() string { return "-i " + c.iface + " -j DROP" }

// hold puts it in, when WireGuard starts: a device with an exit must never go out here instead.
func (c *Call) hold() {
	if c.run(iptables("", "-C FORWARD "+c.held())...).code != 0 {
		c.run(iptables("", "-I FORWARD "+c.held())...)
	}
}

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
	if st.ClientToClient {
		source = "app"
	}
	return map[string]any{
		"lan_access": st.LANAccess, "lan_subnet": st.LANSubnet, "default_lan_subnet": c.privateLAN(),
		"client_to_client": st.ClientToClient || source != "off", "c2c_source": source, // whose rule it is
		"lan_dev": c.lanCard(), "lan_ip": c.lanAddress(), "wg_subnet": c.vpn(), "split_clients": c.splitDevices(st.LANSubnet),
		"own_names": maps.Clone(st.OwnNames), "ending": st.Ending, "ending_alone": st.EndingAlone,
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

// handmade finds the lines in <iface>.conf with which somebody let devices reach each other.
func (c *Call) handmade() *regexp.Regexp { return handmadeIn(c.iface) }

func handmadeIn(iface string) *regexp.Regexp {
	return regexp.MustCompile(strings.ReplaceAll(fmt.Sprintf(
		`(?m)^ *(PostUp *= *iptables +-I|PostDown *= *iptables +-D) +DOCKER-USER +-i +%s +-o +%[1]s +-j +ACCEPT *(\n|\z)`,
		regexp.QuoteMeta(iface)), " ", `[ \t]`))
}
