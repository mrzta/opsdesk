// Package linux is the Ubuntu side of the VPN service: the kernel's own WireGuard, policy routes, nftables and systemd-resolved.
// What it does and when is decided in package machine, and which rules hold in package firewall, both the same as on Windows.
package linux

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/mesh"
	"wintray/internal/vpn/wire"
)

const (
	Adapter     = "opsdesk0"
	ExitAdapter = "opsdesk1"

	// mark is on what the tunnels and the service itself send. It goes past the VPN's routes and rules; only root can set it.
	mark = 0x4f505344

	// The VPN's networks win over everything. What is on this PC's own networks comes next, and only then the way for all the rest.
	tableOwn, tableRest             = 51831, 51832
	ruleOwn, ruleNear, ruleRest int = 5180, 5181, 5182
)

// Resolver tells the system which DNS servers a link has. all: every name is asked there.
type Resolver interface {
	Set(link int, servers []netip.Addr, all bool) error
	Flush()
}

// Engine drives the two tunnels.
type Engine struct {
	Log func(string, ...any)
	DNS Resolver

	mu      sync.Mutex
	on, out bool // the tunnel to the server, and to the exit node
	profile machine.Profile

	servers, exitServers []netip.Addr // the DNS servers of each

	home  home
	share *sharer

	peers   mesh.Plan // the other devices that the tunnel to the server has as peers of its own (peers_linux.go)
	guarded bool      // they reach nothing but this PC's own address
}

// Up starts the tunnel, replacing the one that runs. A name that cannot be found yet is no failure: Lookup finds it later.
func (e *Engine) Up(p machine.Profile) error {
	if err := p.Settings.Validate(); err != nil {
		return err
	}
	at, _ := lookup(p.Settings.Server.Endpoint)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.profile, e.peers, e.guarded = p, mesh.Plan{}, false // a new tunnel knows nobody but the server
	err := e.start(Adapter, p, at)
	e.on = err == nil
	return err
}

func (e *Engine) Down() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.on = false
	err := remove(Adapter)
	if e.guarded && err == nil {
		e.guarded, err = false, unguard()
	}
	return err
}

// ExitUp starts the second tunnel, straight to an exit node. Its address is a number: nothing is looked up.
func (e *Engine) ExitUp(x machine.ExitProfile) error {
	p := x.Profile()
	at, err := netip.ParseAddrPort(p.Settings.Server.Endpoint)
	if err != nil {
		return errors.New("the exit node's address is not valid")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	err = e.start(ExitAdapter, p, at)
	e.out = err == nil
	return err
}

func (e *Engine) ExitDown() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.out = false
	if err := remove(ExitAdapter); err != nil {
		e.Log("the link to the exit node did not go: %v", err)
	}
}

// remove takes a link away; its routes, addresses and DNS servers go with it.
func remove(name string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		var none netlink.LinkNotFoundError
		if errors.As(err, &none) {
			return nil
		}
		return err
	}
	return netlink.LinkDel(link)
}

// start makes a link and its tunnel, or neither.
func (e *Engine) start(name string, p machine.Profile, at netip.AddrPort) (err error) {
	conf, err := config(p, at)
	if err != nil {
		return err
	}
	if err := remove(name); err != nil {
		return fmt.Errorf("the link from before did not go: %w", err)
	}
	s := p.Settings
	mtu := s.MTU
	if mtu == 0 {
		mtu = 1420
	}
	link := &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: name, MTU: mtu}}
	if err := netlink.LinkAdd(link); err != nil {
		return fmt.Errorf("the network link could not be made: %w", err)
	}
	defer func() {
		if err != nil {
			_ = netlink.LinkDel(link)
		}
	}()
	w, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("WireGuard does not answer: %w", err)
	}
	defer w.Close()
	if err := w.ConfigureDevice(name, *conf); err != nil {
		return fmt.Errorf("the tunnel could not be set up: %w", err)
	}
	for _, a := range s.Addresses {
		x, err := netip.ParsePrefix(a)
		if err != nil {
			return err
		}
		// Only the address itself: what else is in its network is in the routes, when it belongs in the tunnel.
		one := netip.PrefixFrom(x.Addr(), x.Addr().BitLen())
		if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: ipNet(one), Flags: unix.IFA_F_NODAD}); err != nil {
			return fmt.Errorf("the VPN address could not be set: %w", err)
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("the link could not be started: %w", err)
	}
	if err := steer(); err != nil {
		return err
	}
	for _, r := range conf.Peers[0].AllowedIPs {
		table := tableOwn
		if ones, _ := r.Mask.Size(); ones < 8 {
			table = tableRest
		}
		if r.IP.To4() == nil && !hasIPv6(s) {
			continue // no address to send from; the rules hold IPv6 back
		}
		if err := netlink.RouteReplace(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: &r, Table: table, Scope: netlink.SCOPE_LINK}); err != nil {
			return fmt.Errorf("the routes could not be set: %w", err)
		}
	}
	var servers []netip.Addr
	defer func() {
		if name == ExitAdapter {
			e.exitServers = servers
		} else {
			e.servers = servers
		}
	}()
	if len(s.DNS) == 0 {
		return nil
	}
	for _, d := range s.DNS {
		x, err := netip.ParseAddr(d)
		if err != nil {
			return err
		}
		servers = append(servers, x)
	}
	// As on Windows, all names are asked in the VPN when it has a DNS server, also when only some networks go through it.
	if err := e.DNS.Set(link.Attrs().Index, servers, true); err != nil {
		return fmt.Errorf("the DNS server could not be set: %w", err)
	}
	return nil
}

func hasIPv6(s wire.Settings) bool {
	for _, a := range s.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is6() {
			return true
		}
	}
	return false
}

// steer makes the three rules that send traffic to the VPN's tables, for both families. They do nothing while the tables are empty.
func steer() error {
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		have, err := netlink.RuleList(family)
		if err != nil {
			return fmt.Errorf("the routing rules could not be read: %w", err)
		}
		there := map[int]bool{}
		for _, r := range have {
			there[r.Priority] = true
		}
		for _, want := range []struct{ priority, table, suppress int }{{ruleOwn, tableOwn, -1}, {ruleNear, unix.RT_TABLE_MAIN, 0}, {ruleRest, tableRest, -1}} {
			if there[want.priority] {
				continue
			}
			r := netlink.NewRule()
			r.Family, r.Priority, r.Table, r.SuppressPrefixlen = family, want.priority, want.table, want.suppress
			r.Mark, r.Invert = mark, true
			if err := netlink.RuleAdd(r); err != nil && !errors.Is(err, unix.EEXIST) {
				return fmt.Errorf("the routing rules could not be set: %w", err)
			}
		}
	}
	return nil
}

// unsteer takes them away again.
func unsteer() {
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		have, _ := netlink.RuleList(family)
		for _, r := range have {
			if r.Priority == ruleOwn || r.Priority == ruleNear || r.Priority == ruleRest {
				_ = netlink.RuleDel(&r)
			}
		}
	}
}

func ipNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

func config(p machine.Profile, at netip.AddrPort) (*wgtypes.Config, error) {
	s := p.Settings
	private, err := wgtypes.ParseKey(p.Private)
	if err != nil {
		return nil, errors.New("the private key is not valid")
	}
	public, err := wgtypes.ParseKey(s.Server.PublicKey)
	if err != nil {
		return nil, errors.New("the server's key is not valid")
	}
	alive := time.Duration(s.Keepalive) * time.Second
	if alive == 0 {
		alive = 25 * time.Second
	}
	peer := wgtypes.PeerConfig{PublicKey: public, PersistentKeepaliveInterval: &alive, ReplaceAllowedIPs: true}
	if s.PresharedKey != "" {
		psk, err := wgtypes.ParseKey(s.PresharedKey)
		if err != nil {
			return nil, errors.New("the shared key is not valid")
		}
		peer.PresharedKey = &psk
	}
	for _, r := range s.Allowed {
		x, err := netip.ParsePrefix(r)
		if err != nil {
			return nil, err
		}
		peer.AllowedIPs = append(peer.AllowedIPs, *ipNet(x.Masked()))
	}
	if at.IsValid() {
		peer.Endpoint = net.UDPAddrFromAddrPort(at)
	}
	m := mark
	return &wgtypes.Config{PrivateKey: &private, FirewallMark: &m, ReplacePeers: true, Peers: []wgtypes.PeerConfig{peer}}, nil
}

// Stats are the last handshake and the bytes since the tunnel started.
func (e *Engine) Stats() (at time.Time, rx, tx uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return stats(Adapter, e.on, e.profile.Settings.Server.PublicKey)
}

func (e *Engine) ExitStats() (at time.Time, rx, tx uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return stats(ExitAdapter, e.out, "")
}

// stats are those of the server of a tunnel: the one with this key, when the tunnel has other devices as peers too.
func stats(name string, on bool, server string) (at time.Time, rx, tx uint64) {
	if !on {
		return
	}
	w, err := wgctrl.New()
	if err != nil {
		return
	}
	defer w.Close()
	d, err := w.Device(name)
	if err != nil || len(d.Peers) == 0 {
		return
	}
	p := d.Peers[0]
	if key, err := wgtypes.ParseKey(server); err == nil && server != "" {
		i := slices.IndexFunc(d.Peers, func(x wgtypes.Peer) bool { return x.PublicKey == key })
		if i < 0 {
			return
		}
		p = d.Peers[i]
	}
	if p.LastHandshakeTime.Unix() > 0 {
		at = p.LastHandshakeTime
	}
	return at, uint64(p.ReceiveBytes), uint64(p.TransmitBytes)
}

// Lookup looks the server's name up again and points the running tunnel at the answer.
func (e *Engine) Lookup() error {
	e.mu.Lock()
	p := e.profile
	e.mu.Unlock()
	at, err := lookup(p.Settings.Server.Endpoint)
	if err != nil {
		return err
	}
	key, err := wgtypes.ParseKey(p.Settings.Server.PublicKey)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.on {
		return nil
	}
	w, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer w.Close()
	return w.ConfigureDevice(Adapter, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: key, UpdateOnly: true, Endpoint: net.UDPAddrFromAddrPort(at)}}})
}

// Answers opens and closes one connection to the server from this PC's VPN address.
func (e *Engine) Answers(from, to string) bool {
	ip := net.ParseIP(from)
	if ip == nil {
		return false
	}
	d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: ip}}
	c, err := d.Dial("tcp", to)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func (e *Engine) NewKey() (private, public string, err error) {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return "", "", errors.New("a key could not be made")
	}
	return k.String(), k.PublicKey().String(), nil
}

// Clear takes away all that a service before this one can have left.
func Clear() error {
	err := errors.Join(remove(Adapter), remove(ExitAdapter))
	unsteer()
	return errors.Join(err, unprotect(), unguard(), (&Engine{}).Names(nil))
}

// uplinks are the DNS servers of this PC's own networks. A test has its own.
var uplinks = systemUplinks

// marked lets a connection of the service go past the VPN.
func marked(_, _ string, c syscall.RawConn) error {
	var err error
	outer := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark) })
	return errors.Join(outer, err)
}

// lookup finds the server's address without the tunnel, so it also works while the VPN is stuck.
func lookup(endpoint string) (netip.AddrPort, error) {
	host, port, err := wire.Endpoint(endpoint)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(ip, port), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	d := net.Dialer{Timeout: 2 * time.Second, Control: marked}
	for _, server := range uplinks() {
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, netip.AddrPortFrom(server, 53).String())
		}}
		one, done := context.WithTimeout(ctx, 2*time.Second)
		ips, err := r.LookupNetIP(one, "ip", host)
		done()
		if err != nil || len(ips) == 0 {
			continue
		}
		for _, ip := range ips {
			if ip = ip.Unmap(); ip.Is4() {
				return netip.AddrPortFrom(ip, port), nil
			}
		}
		return netip.AddrPortFrom(ips[0], port), nil
	}
	return netip.AddrPort{}, errors.New("no answer from DNS")
}
