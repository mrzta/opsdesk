package root

// Links: exit nodes, and LANs offered by other machines.
//
// A node is a server of your own that lets VPN devices out through its own internet connection (exit) or into a
// network it is on (LAN). Each has one extra WireGuard link to this server, inside the VPN connection it already has:
// no new public port, and its own traffic stays as it is. WireGuard picks a peer by destination, so the main interface
// cannot send some devices' internet to one of its peers: devices are chosen by policy routing. Networks this server
// knows (the VPN, LANs) always win over an exit, and an exit that is down means no internet for its devices, never this
// server's by surprise.
//
// A public VPN provider is a link too: this server is an ordinary customer there, with the address, key and server the
// provider gave. It is no device here, and nothing may come in from it.

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	linkTable  = 51900 // + slot: a link's routing table, and its UDP port inside the VPN
	linkAlive  = 75    // seconds without a packet; one is asked for every 30
	linkSteady = 60    // seconds an exit must answer again before the devices that left it go back
)

var (
	linkRe     = regexp.MustCompile(`^opsx\d+$`)
	providerRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
)

func (l *link) table() string { return strconv.Itoa(linkTable + l.Slot) }

// at is an address on a link: 1 is this server, 2 the node. They are never on the internet.
func (l *link) at(end int) string { return fmt.Sprintf("198.18.240.%d", l.Slot*4+end) }

// linkKeyFile holds this server's private key for a link, and in a second line the preshared key a provider gave.
func (h *Helper) linkKeyFile(slot int) string {
	return filepath.Join(h.Etc, "links", strconv.Itoa(slot)+".key")
}

func (h *Helper) saveLinkKeys(slot int, text string) error {
	if err := os.MkdirAll(filepath.Join(h.Etc, "links"), 0o700); err != nil {
		return err
	}
	return writeNew(h.linkKeyFile(slot), text, 0o600)
}

// linkKeys reads them. The private key is made on first use.
func (p *netPlan) linkKeys(slot int) (key, psk string) {
	if !exists(p.linkKeyFile(slot)) {
		if key, p.err = p.key("genkey", ""); p.err == nil {
			p.err = p.saveLinkKeys(slot, key+"\n")
		}
		return key, ""
	}
	lines := strings.Split(readText(p.linkKeyFile(slot))+"\n", "\n")
	return lines[0], lines[1]
}

func (p *netPlan) ip(args ...string) {
	p.must("ip "+strings.Join(args, " "), "", append([]string{"ip"}, args...)...)
}

// wg changes a link. Keys go in through stdin, never on a command line.
func (p *netPlan) wg(stdin string, args ...string) {
	p.must("wg "+args[0], stdin, append([]string{"wg"}, args...)...)
}

// ipRow is a card, a route or a routing rule.
type ipRow struct {
	Ifname, Dst, Dev, Protocol, Src string
	MTU, Priority                   int
	Table                           any
	Addrs                           []struct {
		Local     string
		Prefixlen int
	} `json:"addr_info"`
}

func (c *Call) ipRows(args ...string) (rows []ipRow) {
	_ = json.Unmarshal([]byte(c.run(append([]string{"ip", "-j"}, args...)...).out), &rows)
	return rows
}

// ---- which links answer

// linkSeen: the bytes a link has received, when that last grew, since when it answers, when it was first looked at.
type linkSeen struct {
	RX    int64 `json:"rx"`
	At    int64 `json:"at"`
	Up    int64 `json:"up"`
	First int64 `json:"first"`
}

// linksSeen is kept between two looks. home: the devices that go out here now, because their exit does not answer.
type linksSeen struct {
	cards map[string]linkSeen
	home  []string
}

func (h *Helper) seenFile() string { return filepath.Join(h.Run, "opsdesk-links.json") }

func (h *Helper) saveSeen(s linksSeen) {
	all := map[string]any{"home": s.home}
	for card, x := range s.cards {
		all[card] = x
	}
	if text, err := json.Marshal(all); err == nil && string(text) != readText(h.seenFile()) {
		_ = writeNew(h.seenFile(), string(text), 0o600)
	}
}

func (c *Call) lookAtLinks() linksSeen {
	saved, now := map[string]json.RawMessage{}, time.Now().Unix()
	readJSON(c.seenFile(), &saved)
	s := linksSeen{map[string]linkSeen{}, []string{}}
	_ = json.Unmarshal(saved["home"], &s.home)
	for line := range strings.Lines(c.run("wg", "show", "all", "transfer").out) {
		f := strings.Split(line, "\t")
		if len(f) != 4 || !linkRe.MatchString(f[0]) {
			continue
		}
		var old linkSeen
		_ = json.Unmarshal(saved[f[0]], &old)
		x := linkSeen{At: old.At, Up: old.Up, First: cmp.Or(old.First, now)}
		if x.RX, _ = strconv.ParseInt(f[2], 10, 64); x.RX == 0 {
			x.At = 0
		} else if x.RX != old.RX {
			x.At = now
		}
		if x.At-old.At >= linkAlive {
			x.Up = x.At
		}
		s.cards[f[0]] = x
	}
	c.saveSeen(s)
	return s
}

func (s linksSeen) alive(l *link) bool { return time.Now().Unix()-s.cards[l.card()].At < linkAlive }

// lost is for how many seconds a link has not answered; 0 while it does, and just after a start.
func (s linksSeen) lost(l *link) int64 {
	x, known := s.cards[l.card()]
	if quiet := time.Now().Unix() - max(x.At, x.First); known && quiet >= linkAlive {
		return quiet
	}
	return 0
}

// ---- a change of the network

// netPlan is a state with what it means now, read once: the firewall, the routes and the DNS all follow it.
type netPlan struct {
	*Call
	st      *netState
	devices map[string]device
	links   []*link
	exits   map[string]string // device: its exit. One that is off or gone stays chosen, and blocked
	ways    map[string]int    // device: the slot of the exit it goes out through; 0: no way out, neither internet nor DNS
	out     map[string]string // device: its address at its exit, from which it reaches the networks here
	spare   []string          // the addresses on which new keys are tried, for devices with an exit
	trying  map[string]string // the same for all devices, by name
	home    []string          // devices that go out here meanwhile: they may, and their exit does not answer
	seen    linksSeen
	err     error // the first command that failed
}

func (c *Call) planNet(st *netState) (*netPlan, error) {
	all, err1 := c.devices()
	links, err2 := c.activeLinks(st)
	exits, err3 := c.exitChoices(st)
	p := &netPlan{Call: c, st: st, devices: map[string]device{}, links: links, exits: exits, ways: map[string]int{}, home: []string{}, out: c.outside(st), trying: map[string]string{}}
	for _, d := range all {
		p.devices[d.Name] = d
	}
	if len(st.Links)+len(st.Exits) > 0 {
		p.seen = c.lookAtLinks()
	}
	for device, exit := range exits {
		direct := slices.Contains(st.Direct, device) // it needs no way out here, so it gets none
		if !direct && slices.Contains(st.ExitHome, device) && p.goesHome(device, exitNamed(links, exit)) {
			p.home = append(p.home, device)
		} else if p.ways[device] = 0; !direct && st.Links[exit] != nil { // 0 as well when nothing is there
			p.ways[device] = st.Links[exit].Slot
		}
	}
	slices.Sort(p.home)
	for name, k := range c.newKeys() {
		p.trying[name] = k.IP
		if exits[name] != "" {
			p.spare = append(p.spare, k.IP)
		}
	}
	slices.Sort(p.spare)
	return p, cmp.Or(err1, err2, err3)
}

func exitNamed(links []*link, name string) *link {
	if i := slices.IndexFunc(links, func(l *link) bool { return l.Name == name && l.Exit }); i >= 0 {
		return links[i]
	}
	return nil
}

// goesHome: the exit does not answer. Devices go back once it has answered for a while, so that a shaky exit doesn't
// cut their connections again and again.
func (p *netPlan) goesHome(device string, exit *link) bool {
	return exit == nil || p.seen.lost(exit) > 0 ||
		slices.Contains(p.seen.home, device) && time.Now().Unix()-p.seen.cards[exit.card()].Up < linkSteady
}

// applyLinks makes the links themselves and the routes to the offered LANs. A link that goes away leaves its devices'
// routing table closed, so they are not let out here.
func (p *netPlan) applyLinks() {
	have, mtu := []string{}, 1420
	for _, x := range p.ipRows("link", "show") {
		if x.Ifname == p.iface {
			mtu = cmp.Or(x.MTU, mtu)
		} else if linkRe.MatchString(x.Ifname) {
			have = append(have, x.Ifname)
		}
	}
	if len(p.st.Links)+len(p.st.Exits)+len(have) == 0 {
		return
	}
	for _, card := range have {
		if !slices.ContainsFunc(p.links, func(l *link) bool { return l.card() == card }) {
			p.try("ip", "link", "del", card)
			if p.try(iptables("filter", "-C INPUT "+notCalled(card))...).code == 0 {
				p.try(iptables("filter", "-D INPUT "+notCalled(card))...)
			}
		}
	}
	for _, l := range p.links {
		card := l.card()
		if !slices.Contains(have, card) {
			p.ip("link", "add", card, "type", "wireguard")
		}
		size := max(1280, mtu-80) // a node's link runs inside the VPN connection it already has
		if l.Provider != "" {
			size = 1420
			p.joinProvider(l)
		} else {
			p.joinNode(l)
		}
		p.ip("link", "set", card, "mtu", strconv.Itoa(size), "up")
		// Replies come from addresses that normally live elsewhere.
		_ = os.WriteFile(filepath.Join(p.Sys, "net", "ipv4", "conf", card, "rp_filter"), []byte("2"), 0o644) //nolint:gosec // the kernel's own
		if l.Exit {
			p.ip("-4", "route", "replace", "default", "dev", card, "metric", "10", "table", l.table())
		} else {
			p.try("ip", "-4", "route", "del", "default", "dev", card, "table", l.table())
		}
		const opening = " -p tcp --tcp-flags SYN,RST SYN -j TCPMSS "
		for _, rule := range []string{"-o " + card + opening + "--clamp-mss-to-pmtu", "-i " + card + opening + "--set-mss " + strconv.Itoa(size-40)} {
			if p.try(iptables("mangle", "-C FORWARD "+rule)...).code != 0 {
				p.try(iptables("mangle", "-A FORWARD "+rule)...)
			}
		}
	}
	p.routeLANs(p.lookAtLinks())
}

func (p *netPlan) joinNode(l *link) {
	p.atTop("filter", "INPUT", notCalled(l.card())) // what a device asks of this server comes by its own connection, where its rules are
	known := false
	for _, peer := range strings.Fields(p.try("wg", "show", l.card(), "peers").out) {
		if known = known || peer == l.Pub; peer != l.Pub {
			p.try("wg", "set", l.card(), "peer", peer, "remove")
		}
	}
	if p.err != nil {
		return
	}
	key, _ := p.linkKeys(l.Slot)
	set := []string{"set", l.card(), "listen-port", l.table(), "private-key", "/dev/stdin", "peer", l.Pub, "allowed-ips", everything, "persistent-keepalive", "20"}
	if !known { // later WireGuard knows it itself, also when the node had to take another port
		set = append(set, "endpoint", l.IP+":"+l.table())
	}
	p.wg(key+"\n", set...)
	p.ip("-4", "addr", "replace", l.at(1)+"/30", "dev", l.card())
}

// notCalled closes this server to what a provider starts: its link carries every address, this server's own too.
func notCalled(card string) string {
	return "-i " + card + " -m conntrack --ctstate NEW,INVALID -j DROP"
}

// joinProvider makes this server a customer of a public VPN. The link is closed before it is up.
func (p *netPlan) joinProvider(l *link) {
	p.atTop("filter", "INPUT", notCalled(l.card()))
	if p.err != nil {
		return
	}
	key, psk := p.linkKeys(l.Slot)
	if psk != "" {
		psk = "PresharedKey = " + psk + "\n"
	}
	p.wg(fmt.Sprintf("[Interface]\nPrivateKey = %s\nListenPort = %s\n[Peer]\nPublicKey = %s\n%sAllowedIPs = %s\nEndpoint = %s\n"+
		"PersistentKeepalive = 25\n", key, l.table(), l.Pub, psk, everything, l.Endpoint), "syncconf", l.card(), "/dev/stdin")
	has := []string{}
	for _, x := range p.ipRows("-4", "addr", "show", "dev", l.card()) {
		for _, a := range x.Addrs {
			has = append(has, a.Local)
		}
	}
	if !slices.Equal(has, []string{l.Address}) {
		p.try("ip", "-4", "addr", "flush", "dev", l.card()) // with an old one beside it, traffic could still leave from that
		p.ip("-4", "addr", "add", l.Address+"/32", "dev", l.card())
	}
}

// applyExits points each device at its exit. Order matters: a device's internet is closed off before it is pointed at
// a link, so nothing leaves through this server in between.
func (p *netPlan) applyExits() {
	if p.err != nil {
		return
	}
	for _, d := range slices.Compact(slices.Sorted(slices.Values(slices.Concat(p.home, p.seen.home)))) {
		here, exit := slices.Contains(p.home, d), p.exits[d]
		if here == slices.Contains(p.seen.home, d) {
			continue
		}
		via, shown := cmp.Or(exit, "home"), cmp.Or(exit, "this server")
		if here {
			via, shown = "home", "this server, "+exit+" is not answering"
		}
		log.Printf("internet of %s now goes through %s", d, shown)
		p.actionLog("exit-route", d+" via "+via, "")
	}
	if !slices.Equal(p.home, p.seen.home) {
		p.saveSeen(linksSeen{p.seen.cards, p.home})
	}
	known := "pref 5180 iif " + p.iface + " lookup main suppress_prefixlength 0" // networks this server knows
	rule := func(ip string, table any) string {
		return fmt.Sprintf("pref 5181 from %s iif %s lookup %v", ip, p.iface, table)
	}
	families, want, moved := []string{"-4", "-6"}, map[string][]string{}, []string{}
	for _, d := range slices.Sorted(maps.Keys(p.ways)) { // closed routing tables, then who uses them
		table := strconv.Itoa(linkTable + p.ways[d])
		for i, ip := range []string{p.devices[d].IP, p.devices[d].IP6, p.out[d]} {
			if family := families[i%2]; ip != "" {
				p.ip(family, "route", "replace", "unreachable", "default", "metric", "4000", "table", table)
				want[family] = append(want[family], rule(ip, table))
			}
		}
	}
	for _, family := range families {
		var has []string
		first, mine := false, want[family]
		for _, x := range p.ipRows(family, "rule", "show") {
			if x.Priority == 5181 {
				has = append(has, rule(x.Src, x.Table))
			}
			first = first || x.Priority == 5180
		}
		if len(mine) > 0 && !first {
			p.ip(strings.Fields(family + " rule add " + known)...)
		}
		for _, r := range slices.Concat(mine, has) {
			switch wanted, there := slices.Contains(mine, r), slices.Contains(has, r); {
			case wanted == there:
				continue
			case wanted:
				p.ip(strings.Fields(family + " rule add " + r)...)
			default:
				p.try(strings.Fields("ip " + family + " rule del " + r)...)
			}
			if family == "-4" {
				moved = append(moved, strings.Fields(r)[3])
			}
		}
		if len(mine) == 0 && (first || len(has) > 0) {
			p.try("ip", family, "rule", "del", "pref", "5180")
		}
	}
	slices.Sort(moved)
	for _, ip := range slices.Compact(moved) {
		p.forget(ip)
	}
}

// ---- LANs offered by nodes

// ownNetworks are those this server is on itself, links and the VPN aside. Read from its addresses: the route to a
// network may have been added by a DHCP client, and missing one here would send that LAN, and with it this server's
// own way out, through another machine.
func (c *Call) ownNetworks() []netip.Prefix {
	out := []netip.Prefix{}
	for _, x := range c.ipRows("-4", "addr", "show") {
		for _, a := range x.Addrs {
			ip, err := netip.ParseAddr(a.Local)
			if err == nil && a.Prefixlen <= 30 && x.Ifname != "lo" && x.Ifname != c.iface && !linkRe.MatchString(x.Ifname) {
				out = append(out, netip.PrefixFrom(ip, a.Prefixlen).Masked())
			}
		}
	}
	return out
}

type offeredLAN struct {
	Net   string   `json:"net"`
	Via   string   `json:"via"` // the node that carries it, or "" when this server is on it
	Nodes []string `json:"nodes"`

	card string
	good int
}

// offeredLANs says who carries each LAN: the first node that answers. The one in use stays while it answers, so that
// connections are not cut for nothing.
func (p *netPlan) offeredLANs(seen linksSeen, routes []ipRow) []offeredLAN {
	out, own := []offeredLAN{}, p.ownNetworks()
	for _, l := range p.links {
		for _, n := range l.LANs {
			i := slices.IndexFunc(out, func(o offeredLAN) bool { return o.Net == n })
			if i < 0 {
				i, out = len(out), append(out, offeredLAN{Net: n})
			}
			o, good := &out[i], 1
			if seen.alive(l) {
				good = 2
				if slices.ContainsFunc(routes, func(r ipRow) bool { return r.Dst == n && r.Dev == l.card() }) {
					good = 3
				}
			}
			if o.Nodes = append(o.Nodes, l.Name); good > o.good {
				o.Via, o.card, o.good = l.Name, l.card(), good
			}
			if lan, err := netip.ParsePrefix(n); err == nil && slices.ContainsFunc(own, lan.Overlaps) {
				o.Via, o.card = "", ""
			}
		}
	}
	slices.SortFunc(out, func(a, b offeredLAN) int { return cmp.Compare(a.Net, b.Net) })
	return out
}

func (c *Call) mainRoutes() []ipRow { return c.ipRows("-4", "route", "show", "table", "main") }

// routeLANs points every offered LAN at the node that carries it now.
func (p *netPlan) routeLANs(seen linksSeen) {
	routes, using := p.mainRoutes(), map[string]string{}
	for _, r := range routes {
		if linkRe.MatchString(r.Dev) && r.Protocol == "static" {
			using[r.Dst] = r.Dev
		}
	}
	for _, o := range p.offeredLANs(seen, routes) {
		if o.card == "" {
			continue
		}
		if was := using[o.Net]; was != o.card {
			if p.ip("-4", "route", "replace", o.Net, "dev", o.card, "proto", "static"); p.err != nil {
				return
			}
			log.Printf("LAN %s now goes through %s (was %s)", o.Net, o.Via, cmp.Or(was, "-"))
			p.actionLog("lan-route", o.Net+" via "+o.Via, "")
		}
		delete(using, o.Net)
	}
	for lan, card := range using {
		p.try("ip", "-4", "route", "del", lan, "dev", card)
	}
}

// ---- the commands

func (c *Call) cmdLinksStatus([]string) error {
	p, err := c.planNet(c.loadNet())
	if err != nil {
		return err
	}
	dns, err := c.exitDNSState(p.st, p.home)
	if err != nil {
		return err
	}
	nodes, devices, may := []any{}, append([]string{}, slices.Sorted(maps.Keys(p.exits))...), []string{}
	for _, l := range p.links {
		node := map[string]any{
			"name": l.Name, "exit": l.Exit, "provider": l.Provider, "place": l.Place, "lans": append([]string{}, l.LANs...),
			"alive": p.seen.alive(l), "lost": p.seen.lost(l),
			"devices": slices.DeleteFunc(slices.Clone(devices), func(d string) bool { return p.exits[d] != l.Name }),
		}
		if l.Provider == "" { // what the node needs for its side of the link
			node["for"], node["endpoint"], node["address"] = l.For, c.vpnIP()+":"+l.table(), l.at(2)
			node["public_key"] = strings.TrimSpace(p.try("wg", "show", l.card(), "public-key").out)
		}
		nodes = append(nodes, node)
	}
	for _, d := range devices {
		if slices.Contains(p.st.ExitHome, d) {
			may = append(may, d)
		}
	}
	return c.answer(map[string]any{
		"nodes": nodes, "exits": p.exits, "dns": dns, "lans": p.offeredLANs(p.seen, c.mainRoutes()), "own": c.ownNetworks(),
		"fallback": may, "home": p.home, // who may go out here instead, and who does so now
	})
}

// cmdLinksCheck runs every half minute. It keeps this server's own DNS running, hands a LAN over when the node that
// carries it stopped answering, and lets devices that chose so go out here while their exit is down. New keys of
// devices that were not confirmed end too.
func (c *Call) cmdLinksCheck([]string) error {
	if err := errors.Join(c.endNewKeys(), c.endNextKeys()); err != nil {
		return err
	}
	if c.dnsOn() && c.dnsPID(0) == 0 {
		if err := c.restartDNS(); err != nil {
			log.Printf("the DNS service did not start: %v", err)
		}
	}
	if st := c.loadNet(); len(st.Links)+len(st.Exits) > 0 {
		p, err := c.planNet(st)
		if err != nil {
			return err
		}
		stale := !slices.Equal(p.home, p.seen.home)
		for _, l := range p.links {
			// Ask for an answer, which counts at the next look. Keepalives are not enough: each one a node receives puts
			// off its own, so an idle node can stay silent for two minutes. WireGuard itself answers within 10 seconds,
			// whatever the node's firewall does with the packet.
			knock(l.card(), cmp.Or(l.Ask, l.at(2)))
			// A node that was off while the network was applied has no link now: only applying brings it back.
			_, there := p.seen.cards[l.card()]
			stale = stale || !there
		}
		if stale {
			p.err = c.applyNetwork(st)
		} else if p.routeLANs(p.seen); p.err == nil {
			p.err = c.applyExitDNS(st)
		}
		if p.err != nil {
			return p.err
		}
	}
	return c.answer(struct{}{})
}

// nodeNamed refuses a name that no device has.
func (c *Call) nodeNamed(name string) error {
	all, err := c.devices()
	if err == nil && !slices.ContainsFunc(all, func(d device) bool { return d.Name == name }) {
		return die("no such client")
	}
	return err
}

// cmdLinkSet is what a node offers from now on: NODE {"pub", "exit", "lans", "for"}. Offering nothing removes it.
func (c *Call) cmdLinkSet(args []string) error {
	if len(args) != 2 {
		return die("usage: link-set NODE JSON")
	}
	if err := c.nodeNamed(args[0]); err != nil {
		return err
	}
	st, offer := c.loadNet(), link{}
	if err := json.Unmarshal([]byte(args[1]), &offer); err != nil {
		return err
	}
	l := st.Links[args[0]]
	if l == nil {
		l = &link{Slot: st.freeSlot()}
	}
	l.Pub, l.Exit, l.LANs, l.For = cmp.Or(offer.Pub, l.Pub), offer.Exit, []string{}, nil
	if offer.For != nil {
		l.For = []string{}
	}
	for _, name := range offer.For {
		if err := c.nodeNamed(name); err != nil {
			return err
		}
		l.For = append(l.For, name)
	}
	for _, text := range offer.LANs {
		n, err := privateCIDR(text)
		if err != nil {
			return err
		}
		if n.Overlaps(c.vpn()) {
			return die("that network is the VPN's own")
		}
		for name, other := range st.Links {
			// The very same network from two nodes is one place with a spare: the first that answers carries it (offeredLANs).
			if name != args[0] && slices.ContainsFunc(other.LANs, func(lan string) bool { o, ok := parseNet(lan); return ok && o.Overlaps(n) && o != n }) {
				return die("%s shares a network with the same addresses", name)
			}
		}
		if slices.ContainsFunc(c.ownNetworks(), n.Overlaps) {
			return die("this server is on a network with the same addresses, %s, so it can't be told apart", n)
		}
		l.LANs = append(l.LANs, n.String())
	}
	offers := l.Exit || len(l.LANs) > 0
	if offers && !keyRe.MatchString(l.Pub) {
		return die("bad public key")
	}
	switch {
	case !offers && st.Links[args[0]] == nil:
		return c.cmdLinksStatus(nil)
	case !offers:
		return c.removeLink(st, args[0])
	case l.Slot > linkMax:
		return die("no room for another link")
	}
	if st.Links == nil {
		st.Links = map[string]*link{}
	}
	st.Links[args[0]] = l
	if !l.Exit {
		st.leaveExit(args[0])
	}
	return c.changeLinks(st)
}

// freeSlot is the first one that no link has.
func (st *netState) freeSlot() int {
	slot := 1
	for used := slices.Collect(maps.Values(st.Links)); slices.ContainsFunc(used, func(o *link) bool { return o.Slot == slot }); {
		slot++
	}
	return slot
}

// changeLinks applies a change and answers with how the links are now.
func (c *Call) changeLinks(st *netState) error {
	if err := c.changeNet(st, nil); err != nil {
		return err
	}
	return c.cmdLinksStatus(nil)
}

// leaveExit gives the devices of an exit this server's internet again. The page says so before it asks. One that
// connects there by itself did not have it, and does not get it.
func (st *netState) leaveExit(name string) {
	maps.DeleteFunc(st.Exits, func(device, exit string) bool { return exit == name && !slices.Contains(st.Direct, device) })
}

// removeLink takes a link away; its key only when it is gone, as putting it back would need it.
func (c *Call) removeLink(st *netState, name string) error {
	key := c.linkKeyFile(st.Links[name].Slot)
	delete(st.Links, name)
	st.leaveExit(name)
	if err := c.changeLinks(st); err != nil {
		return err
	}
	return removeFile(key)
}

func (c *Call) providerNamed(args []string, st *netState) (string, error) {
	switch {
	case len(args) == 0 || !providerRe.MatchString(args[0]):
		return "", die("invalid name")
	case c.nodeNamed(args[0]) == nil:
		return "", die("a device already has that name")
	case st.Links[args[0]] != nil && st.Links[args[0]].Provider == "":
		return "", die("a server already has that name")
	}
	return args[0], nil
}

// cmdProviderSet is going out through a public VPN as its customer: NAME, and JSON on stdin. Without a key the saved
// one stays.
func (c *Call) cmdProviderSet(args []string) error {
	st := c.loadNet()
	name, err := c.providerNamed(args, st)
	if err != nil {
		return err
	}
	var given struct {
		link
		Key string `json:"key"`
		PSK string `json:"psk"`
	}
	if err := json.NewDecoder(io.LimitReader(c.in, 16384)).Decode(&given); err != nil {
		return err
	}
	for _, key := range []string{given.Pub, cmp.Or(given.Key, given.Pub), cmp.Or(given.PSK, given.Pub)} {
		if !keyRe.MatchString(key) {
			return die("the provider's keys are not valid")
		}
	}
	l := &link{Slot: 1, Exit: true, LANs: []string{}, Pub: given.Pub, Address: given.Address, Ask: given.Ask,
		Provider: cmp.Or(cut(given.Provider, 20), "file"), Place: cut(given.Place, 60)}
	if old := st.Links[name]; old != nil {
		l.Slot = old.Slot
	} else {
		if l.Slot = st.freeSlot(); l.Slot > linkMax {
			return die("no room for another exit")
		}
		if given.Key == "" {
			return die("the private key is missing")
		}
	}
	at := strings.LastIndex(given.Endpoint, ":")
	host, port := given.Endpoint[:max(at, 0)], given.Endpoint[at+1:]
	for _, text := range []string{host, l.Address, l.Ask} {
		if a, err := netip.ParseAddr(text); err != nil || !a.Is4() {
			return die("the provider's addresses are not valid")
		}
	}
	if c.vpn().Contains(netip.MustParseAddr(l.Address)) {
		return die("the provider gives an address that this VPN already uses")
	}
	if !validPort(port) {
		return die("The port must be 1-65535")
	}
	l.Endpoint = host + ":" + strconv.Itoa(atoi(port))
	if st.Links == nil {
		st.Links = map[string]*link{}
	}
	st.Links[name] = l
	before := readText(c.linkKeyFile(l.Slot))
	if given.Key != "" {
		if err := c.saveLinkKeys(l.Slot, strings.TrimSpace(given.Key+"\n"+given.PSK)+"\n"); err != nil {
			return err
		}
	}
	if err := c.changeNet(st, nil); err != nil {
		if before != "" { // the old key belongs to the old state
			_ = c.saveLinkKeys(l.Slot, before)
			_ = c.applyNetwork(c.loadNet())
		} else {
			_ = removeFile(c.linkKeyFile(l.Slot))
		}
		return err
	}
	return c.cmdLinksStatus(nil)
}

func cut(text string, n int) string {
	r := []rune(text)
	return string(r[:min(n, len(r))])
}

// cmdProviderRemove stops using a provider: NAME. Its devices go out through this server again.
func (c *Call) cmdProviderRemove(args []string) error {
	st := c.loadNet()
	name, err := c.providerNamed(args, st)
	if err != nil {
		return err
	}
	if st.Links[name] == nil {
		return die("no such provider")
	}
	st.ExitHome = slices.DeleteFunc(st.ExitHome, func(d string) bool { return st.Exits[d] == "" || st.Exits[d] == name })
	return c.removeLink(st, name)
}

// cmdExitSet sends a device's internet out through a node: DEVICE [NODE [home|block]]. Without one, through this
// server. The last word says what happens while the node does not answer; left out, that stays as it is.
func (c *Call) cmdExitSet(args []string) error {
	if len(args) < 1 || len(args) > 3 || len(args) == 3 && args[2] != "home" && args[2] != "block" {
		return die("usage: exit-set DEVICE [NODE [home|block]]")
	}
	return c.setExit(args, false, "")
}

// cmdExitDirect: the device has its own connection to this exit: DEVICE NODE [ADDRESS]. With one tunnel for this server and
// the exit, ADDRESS is the one it has there. From then on none of its internet and
// none of its DNS leaves here, whatever happens to that exit, until exit-set says where it goes.
func (c *Call) cmdExitDirect(args []string) error {
	if len(args) != 2 && len(args) != 3 {
		return die("usage: exit-direct DEVICE NODE [ADDRESS]")
	}
	outside := ""
	if len(args) == 3 {
		n, ok := parseNet(args[2])
		if !ok || !n.Addr().Is4() || !n.IsSingleIP() {
			return die("bad address %s", quoted(args[2]))
		}
		outside = n.Addr().String()
	}
	return c.setExit([]string{args[0], args[1], "block"}, true, outside)
}

func (c *Call) setExit(args []string, direct bool, outside string) error {
	st, device := c.loadNet(), args[0]
	if err := c.nodeNamed(device); err != nil {
		return err
	}
	exits, err1 := c.exitChoices(st)
	links, err2 := c.activeLinks(st)
	if err := cmp.Or(err1, err2); err != nil {
		return err
	}
	delete(exits, device)
	if len(args) > 1 {
		if args[1] == device {
			return die("a node can't be its own exit")
		}
		if exitNamed(links, args[1]) == nil {
			return die("%s is not an exit node", args[1])
		}
		exits[device] = args[1]
	}
	st.Exits = exits
	st.ExitHome = slices.DeleteFunc(st.ExitHome, func(d string) bool { return exits[d] == "" || d == device && len(args) == 3 })
	if len(args) == 3 && args[2] == "home" {
		st.ExitHome = append(st.ExitHome, device)
	}
	slices.Sort(st.ExitHome)
	st.Direct = slices.DeleteFunc(st.Direct, func(d string) bool { return exits[d] == "" || d == device })
	if direct {
		st.Direct = append(st.Direct, device)
	}
	// An address has one device: the last that got it.
	maps.DeleteFunc(st.Outside, func(d, ip string) bool { return d == device || ip == outside || !slices.Contains(st.Direct, d) })
	if outside != "" {
		if st.Outside == nil {
			st.Outside = map[string]string{}
		}
		st.Outside[device] = outside
	}
	return c.changeLinks(st)
}
