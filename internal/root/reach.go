package root

import (
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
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

// addresses are those that a device sends from.
func (p *netPlan) addresses(device string) (from []string) {
	for _, ip := range []string{p.devices[device].IP, p.out[device]} {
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

// notHome closes the network that this server is in for the devices that may not reach it, before it is opened for the others.
func (p *netPlan) notHome(card string) (fwd []string) {
	if !p.st.LANAccess {
		return nil // it is closed for all
	}
	for _, device := range p.here() {
		if p.reachesHome(device) {
			continue
		}
		for _, from := range p.addresses(device) {
			for _, n := range append(slices.Clone(notInternet), p.st.LANSubnet) {
				fwd = append(fwd, fmt.Sprintf("-s %s -i %s -o %s -d %s -j DROP", from, p.iface, card, n))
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
// nothing else that runs on this server; and nobody goes around the names that are hidden from them.
func (p *netPlan) inside() (in []string) {
	for _, device := range p.here() {
		for _, ip := range p.addresses(device) {
			from := "-s " + ip + " -i " + p.iface
			if p.hides(device) {
				for _, proto := range []string{"udp", "tcp"} {
					for _, ports := range []string{"53", fmt.Sprintf("%d:%d", exitPort, exitPort+linkMax)} {
						in = append(in, fmt.Sprintf("%s -p %s --dport %s -j DROP", from, proto, ports))
					}
				}
			}
			if p.reachesHome(device) {
				continue
			}
			open := []string{"-m conntrack --ctstate RELATED,ESTABLISHED", "-p icmp", "-p tcp --dport " + pagePort()}
			for _, proto := range []string{"udp", "tcp"} {
				open = append(open, "-p "+proto+" --dport 53", fmt.Sprintf("-p %s --dport %d:%d", proto, exitPort, namePort+linkMax))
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

// applySix does the same on an old server whose VPN has an IPv6 network as well. There it is all or nothing: a device that may not reach
// everything has no IPv6 here, and uses IPv4 instead.
func (p *netPlan) applySix() {
	if p.err != nil || p.server["SUBNET6"] == "" {
		return
	}
	text, all := "*filter\n:"+fwdChain+" - [0:0]\n", true
	for _, device := range p.here() {
		if all = all && p.reachesAll(device); !p.reachesAll(device) || !p.reachesHome(device) {
			if ip, err := netip.ParseAddr(p.devices[device].IP); err == nil {
				text += fmt.Sprintf("-A %s -s %s -i %s -j DROP\n", fwdChain, p.ip6(ip), p.iface)
			}
		}
	}
	if !all || !p.open() {
		text += fmt.Sprintf("-A %s -i %s -o %[2]s -j DROP\n", fwdChain, p.iface)
	}
	p.must("ip6tables-restore", text+"COMMIT\n", "ip6tables-restore", "--noflush", "--wait")
	for _, chain := range []string{"FORWARD", "INPUT"} {
		if p.try("ip6tables", "--wait", "-C", chain, "-j", fwdChain).code != 0 {
			p.must("ip6tables -I "+chain, "", "ip6tables", "--wait", "-I", chain, "1", "-j", fwdChain)
		}
	}
}

// pagePort is where the web interface is.
func pagePort() string {
	if port := os.Getenv("OPSDESK_VPN_PORT"); validPort(port) {
		return port
	}
	return "8090"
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
