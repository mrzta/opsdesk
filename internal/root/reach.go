package root

import (
	"fmt"
	"log"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// What each device may reach here besides the internet: other devices, the networks that they share, and the network that this server is
// in. The web interface says it (names-set). Without a rule of its own a device goes by the switches: the one for all devices, and the one
// for the network here.
const (
	anyDevice = "*"    // every other device
	asSwitch  = "?"    // no rule of its own: as the switches say, and in any case the devices beside it in the list
	homeLAN   = "@lan" // the network that this server is in, when that is open, and what else runs on this server

	inChain  = "OPSDESK-IN" // filter: what devices ask of this server itself
	namePort = 10600        // and the slot of the exit: where the web interface answers for names that a device may not know
)

// free is a device without a rule of its own.
func (p *netPlan) free(device string) bool {
	list, said := p.st.Reach[device]
	return !said || slices.Contains(list, asSwitch)
}

func (p *netPlan) says(device, what string) bool { return slices.Contains(p.st.Reach[device], what) }

// open is whether devices reach each other in general.
func (p *netPlan) open() bool {
	return p.st.ClientToClient || p.handmade().MatchString(readText(p.wgConf()))
}

func (p *netPlan) reachesAll(device string) bool {
	return p.says(device, anyDevice) || p.open() && p.free(device)
}

func (p *netPlan) reachesHome(device string) bool { return p.free(device) || p.says(device, homeLAN) }

// reachesBehind is whether it may reach the networks of a node, when they are for it at all.
func (p *netPlan) reachesBehind(device, node string) bool {
	return p.free(device) || p.says(device, anyDevice) || p.says(device, node)
}

// addresses are those that a device sends from: its own, the one at its exit, and the one on which it tries a new key.
func (p *netPlan) addresses(device string) (from []string) {
	for _, ip := range []string{p.devices[device].IP, p.out[device], p.trying[device]} {
		if ip != "" {
			from = append(from, ip)
		}
	}
	return from
}

// here are the devices, sorted. One that is switched off has its rules too: they are there when it comes back.
func (p *netPlan) here() []string {
	return slices.DeleteFunc(slices.Sorted(maps.Keys(p.devices)), func(name string) bool { return p.devices[name].IP == "" })
}

// between are the rules from device to device. All of it is decided here.
func (p *netPlan) between() (fwd []string) {
	pass, devices := " -i "+p.iface+" -o "+p.iface, p.here()
	if !slices.ContainsFunc(devices, func(d string) bool { return !p.reachesAll(d) }) && (p.open() || len(devices) > 0) {
		return []string{p.eachOther()}
	}
	// Whoever is reached may answer, and no more than that.
	fwd = []string{pass[1:] + " -m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -j ACCEPT"}
	// A connection that it had open before there was a rule must not go on as one that the other side began.
	for _, device := range devices {
		if !p.free(device) {
			for _, ip := range p.addresses(device) {
				fwd = append(fwd, "-d "+ip+pass+" -p tcp ! --syn -m conntrack --ctstate NEW -j DROP")
			}
		}
	}
	for _, device := range devices {
		for _, from := range p.addresses(device) {
			if p.reachesAll(device) {
				fwd = append(fwd, "-s "+from+pass+" -j ACCEPT")
				continue
			}
			for _, name := range p.st.Reach[device] {
				if to := p.devices[name]; to.IP != "" {
					fwd = append(fwd, "-s "+from+" -d "+to.IP+pass+" -j ACCEPT")
				}
			}
		}
	}
	return append(fwd, strings.Replace(p.eachOther(), "ACCEPT", "DROP", 1)) // in a network of its own nothing else says no
}

// notHome closes the network that this server is in for the devices that may not reach it, before it is opened for the others. At this
// server's own address on the internet they get its websites, as everybody does.
func (p *netPlan) notHome(card string) (fwd []string) {
	closed := []string{}
	if p.st.LANAccess { // else it is closed for all
		closed = append(slices.Clone(notInternet), p.st.LANSubnet)
	}
	host := hostAddress()
	for _, device := range p.here() {
		if p.reachesHome(device) {
			continue
		}
		for _, ip := range p.addresses(device) {
			from := fmt.Sprintf("-s %s -i %s -o %s -d ", ip, p.iface, card)
			for _, n := range closed {
				fwd = append(fwd, from+n+" -j DROP")
			}
			if host.IsValid() && !host.Addr().IsPrivate() {
				for _, web := range []string{" -p tcp --dport 80", " -p tcp --dport 443", " -p udp --dport 443"} {
					fwd = append(fwd, from+host.Addr().String()+web+" -j ACCEPT")
				}
				fwd = append(fwd, from+host.Addr().String()+" -j DROP")
			}
		}
	}
	return fwd
}

// nothingElse is the end for a device that may not reach the network here: also what another container on this server offers.
func (p *netPlan) nothingElse() (fwd []string) {
	for _, device := range p.here() {
		if !p.reachesHome(device) {
			for _, ip := range p.addresses(device) {
				fwd = append(fwd, "-s "+ip+" -i "+p.iface+" -j DROP")
			}
		}
	}
	return fwd
}

// notBehind does the same for a network behind a node.
func (p *netPlan) notBehind(l *link, network string) (fwd []string) {
	for _, device := range p.here() {
		fwd = append(fwd, p.notFor(device, l, network)...)
	}
	return fwd
}

func (p *netPlan) notFor(device string, l *link, network string) (fwd []string) {
	if p.reachesBehind(device, l.Name) {
		return nil
	}
	for _, from := range p.addresses(device) {
		fwd = append(fwd, fmt.Sprintf("-i %s -o %s -s %s -d %s -j DROP", p.iface, l.card(), from, network))
	}
	return fwd
}

// hides is whether a rule keeps names of other devices from this one: then the web interface answers it (internal/dnsfilter).
func (p *netPlan) hides(device string) bool {
	return p.st.hasNames() && !p.free(device) && !p.says(device, anyDevice)
}

func (st *netState) hasNames() bool { return st.Ending != "" && len(st.Names)+len(st.OwnNames) > 0 }

// dnsPort is where the questions of a device go; without a way out, where nobody answers.
func (p *netPlan) dnsPort(device string) int {
	slot, exit := p.ways[device]
	switch {
	case exit && slot == 0:
		return exitPort
	case p.hides(device):
		return namePort + slot
	case exit:
		return exitPort + slot
	}
	return 53
}

// inside are the rules for what devices ask of this server itself. Whoever may not reach the network here gets the page and the DNS, and
// nothing else that runs on this server; and nobody goes around the names that are hidden from them, or to the DNS of another exit.
func (p *netPlan) inside() (in []string) {
	for _, ip := range p.noNames() {
		for _, proto := range []string{"udp", "tcp"} {
			in = append(in, fmt.Sprintf("-s %s -i %s -p %s --dport 53 -j DROP", ip, p.iface, proto))
		}
	}
	for _, device := range p.here() {
		if p.free(device) {
			continue
		}
		for _, ip := range p.addresses(device) {
			from, port := "-s "+ip+" -i "+p.iface, p.dnsPort(device)
			for _, proto := range []string{"udp", "tcp"} {
				if port != exitPort { // there nobody answers
					in = append(in, fmt.Sprintf("%s -p %s --dport %d -j RETURN", from, proto, port))
				}
				in = append(in, fmt.Sprintf("%s -p %s --dport 53 -j DROP", from, proto),
					fmt.Sprintf("%s -p %s --dport %d:%d -j DROP", from, proto, exitPort, namePort+linkMax))
			}
			if p.reachesHome(device) {
				continue
			}
			open := []string{"-m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY", "-p icmp"}
			for _, port := range pagePorts() {
				open = append(open, "-p tcp --dport "+port)
			}
			for _, l := range p.links {
				if l.Name == device && l.Provider == "" { // the link on which it shares its own network
					open = append(open, "-p udp --dport "+l.table())
				}
			}
			for _, what := range open {
				in = append(in, from+" "+what+" -j RETURN")
			}
			in = append(in, from+" -j DROP")
		}
	}
	return in
}

// endOld ends what devices still had open to others and may not any more. The rest goes on.
func (p *netPlan) endOld(before, after string) {
	all := "-A " + fwdChain + " " + p.eachOther() + "\n"
	lost := strings.Contains(before, all) && !strings.Contains(after, all)
	mine := func(rules, ip string) (out string) {
		for line := range strings.Lines(rules) {
			if strings.Contains(strings.ReplaceAll(line, "/32 ", " "), " -s "+ip+" ") && strings.Contains(line, " -o "+p.iface+" ") {
				out += line
			}
		}
		return out
	}
	for _, device := range p.here() {
		for _, ip := range p.addresses(device) {
			if !p.reachesAll(device) && (lost || mine(before, ip) != mine(after, ip)) {
				p.forget(ip, "-d", p.vpn().String())
			}
		}
	}
}

// applySix is for an old server whose VPN has an IPv6 network as well. All rules are about IPv4, so nothing of IPv6 goes on from the VPN: not to other devices,
// not to the network here, not to the internet. Devices use IPv4 for that at once. One with a rule of its own does not reach this server itself over IPv6 either.
func (p *netPlan) applySix() {
	if p.err != nil || p.server["SUBNET6"] == "" {
		return
	}
	text := "*filter\n:" + fwdChain + " - [0:0]\n:" + inChain + " - [0:0]\n"
	ruled := false
	for _, device := range p.here() {
		if ip, err := netip.ParseAddr(p.devices[device].IP); err == nil && !p.free(device) {
			text += fmt.Sprintf("-A %s -s %s -i %s -j DROP\n", inChain, p.ip6(ip), p.iface)
			ruled = true
		}
	}
	const no = " -j REJECT --reject-with icmp6-adm-prohibited" // an answer, so that nobody waits for one
	text += "-A " + fwdChain + " -i " + p.iface
	restore := []string{"ip6tables-restore", "--noflush", "--wait"}
	if p.runFor(time.Minute, text+no+"\nCOMMIT\n", restore...).code != 0 {
		r := p.runFor(time.Minute, text+" -j DROP\nCOMMIT\n", restore...)
		if r.code != 0 && !ruled && strings.TrimSpace(readText(filepath.Join(p.Sys, "net", "ipv6", "conf", "all", "forwarding"))) != "1" {
			log.Printf("this machine has no firewall for IPv6. It passes none of it on now, so nothing is open: leave net.ipv6.conf.all.forwarding off")
			return
		}
		if r.code != 0 {
			p.err = die("ip6tables-restore failed: %s", r.why())
			return
		}
	}
	for _, hook := range [][2]string{{"FORWARD", fwdChain}, {"INPUT", inChain}} {
		if p.try("ip6tables", "--wait", "-C", hook[0], "-j", hook[1]).code != 0 {
			p.must("ip6tables -I "+hook[0], "", "ip6tables", "--wait", "-I", hook[0], "1", "-j", hook[1])
		}
	}
	if p.try("ip6tables", "--wait", "-C", "INPUT", "-j", fwdChain).code == 0 { // from a version before this
		p.must("ip6tables -D INPUT", "", "ip6tables", "--wait", "-D", "INPUT", "-j", fwdChain)
	}
}

// pagePorts are where the web interface is: one, and 443 when this server has a name of its own.
func pagePorts() []string {
	ports := []string{"8090"}
	if port := os.Getenv("OPSDESK_VPN_PORT"); validPort(port) {
		ports[0] = port
	}
	if os.Getenv("OPSDESK_VPN_DOMAIN") != "" {
		ports = append(ports, "443")
	}
	return ports
}

// goodReach is what the web interface said, in order, and without devices that are gone.
func (c *Call) goodReach(given map[string][]string) (map[string][]string, error) {
	all, err := c.devices()
	if err != nil || given == nil {
		return nil, err
	}
	out := map[string][]string{}
	known := func(name string) bool { return slices.ContainsFunc(all, func(d device) bool { return d.Name == name }) }
	for name, list := range given {
		if !known(name) {
			continue
		}
		list = slices.DeleteFunc(slices.Clone(list), func(x string) bool { return x != anyDevice && x != asSwitch && x != homeLAN && !known(x) || x == name })
		slices.Sort(list)
		out[name] = slices.Compact(append([]string{}, list...))
	}
	return out, nil
}

// noLonger takes a device out, so that a later one with this name gets nothing of it.
func (st *netState) noLonger(name string) (had bool) {
	_, had = st.Reach[name]
	delete(st.Reach, name)
	for d, list := range st.Reach {
		if slices.Contains(list, name) {
			st.Reach[d], had = slices.DeleteFunc(slices.Clone(list), func(x string) bool { return x == name }), true
		}
	}
	return had
}
