// Package win is the Windows side of the VPN service: WireGuard's own driver library, the
// official app's tunnels, the service itself and its installation.
package win

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/conf"
	"golang.zx2c4.com/wireguard/windows/driver"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"wintray/brand"
	"wintray/internal/vpn/firewall"
	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/mesh"
	"wintray/internal/vpn/wire"
)

// Engine drives one adapter through the driver library.
type Engine struct {
	Log func(string, ...any)

	home    home
	mu      sync.Mutex
	adapter *driver.Adapter
	profile machine.Profile
	rules   *firewall.Set
	dns     bool // the rules hold DNS back
	exit    *driver.Adapter
	share   *sharer
	peers   mesh.Plan // the other devices that the tunnel to the server has as peers of its own (peers_windows.go)
}

// adapterGUID is fixed per brand, so Windows keeps one network profile and two brands never
// share an adapter.
func adapterGUID(name string) *windows.GUID {
	h := sha256.Sum256([]byte(name + "\n" + brand.This.Service))
	g := windows.GUID{Data1: uint32(h[0])<<24 | uint32(h[1])<<16 | uint32(h[2])<<8 | uint32(h[3]),
		Data2: uint16(h[4])<<8 | uint16(h[5]), Data3: uint16(h[6])<<8 | uint16(h[7])}
	copy(g.Data4[:], h[8:16])
	return &g
}

func config(p machine.Profile, at netip.AddrPort) (*conf.Config, error) {
	s := p.Settings
	c := &conf.Config{Name: brand.This.Adapter, Peers: make([]conf.Peer, 1)}
	private, err := conf.NewPrivateKeyFromString(p.Private)
	if err != nil {
		return nil, errors.New("the private key is not valid")
	}
	public, err := conf.NewPrivateKeyFromString(s.Server.PublicKey)
	if err != nil {
		return nil, errors.New("the server's key is not valid")
	}
	c.Interface.PrivateKey, c.Peers[0].PublicKey = *private, *public
	if s.PresharedKey != "" {
		psk, err := conf.NewPrivateKeyFromString(s.PresharedKey)
		if err != nil {
			return nil, errors.New("the shared key is not valid")
		}
		c.Peers[0].PresharedKey = *psk
	}
	if c.Interface.MTU = uint16(s.MTU); s.MTU == 0 {
		c.Interface.MTU = 1420
	}
	if c.Peers[0].PersistentKeepalive = uint16(s.Keepalive); s.Keepalive == 0 {
		c.Peers[0].PersistentKeepalive = 25
	}
	for _, a := range s.Addresses {
		x, err := netip.ParsePrefix(a)
		if err != nil {
			return nil, err
		}
		c.Interface.Addresses = append(c.Interface.Addresses, x)
	}
	for _, d := range s.DNS {
		x, err := netip.ParseAddr(d)
		if err != nil {
			return nil, err
		}
		c.Interface.DNS = append(c.Interface.DNS, x)
	}
	for _, r := range s.Allowed {
		x, err := netip.ParsePrefix(r)
		if err != nil {
			return nil, err
		}
		c.Peers[0].AllowedIPs = append(c.Peers[0].AllowedIPs, x.Masked())
	}
	if at.IsValid() {
		c.Peers[0].Endpoint = conf.Endpoint{Host: at.Addr().String(), Port: at.Port()}
	}
	return c, nil
}

// Up starts the tunnel, replacing the one that runs. A name that cannot be found yet is no
// failure: Lookup finds it later.
func (e *Engine) Up(p machine.Profile) error {
	if err := p.Settings.Validate(); err != nil {
		return err
	}
	at, lookupErr := lookup(p.Settings.Server.Endpoint)
	c, err := config(p, at)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	shut(&e.adapter)
	e.profile, e.peers = p, mesh.Plan{} // a new tunnel knows nobody but the server
	_ = lookupErr                       // the machine looks again and logs it then
	return start(&e.adapter, brand.This.Adapter, "adapter", c)
}

// start makes an adapter and its tunnel, or neither.
func start(to **driver.Adapter, name, id string, c *conf.Config) error {
	a, err := driver.CreateAdapter(name, "WireGuard", adapterGUID(id))
	if err != nil {
		return fmt.Errorf("the network adapter could not be made: %w", err)
	}
	*to = a
	if err := errors.Join(a.SetConfiguration(c.ToDriverConfiguration()), a.SetAdapterState(driver.AdapterStateUp)); err != nil {
		shut(to)
		return fmt.Errorf("the tunnel could not be started: %w", err)
	}
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		if err := configure(family, c, a.LUID()); err != nil {
			shut(to)
			return err
		}
	}
	return nil
}

// ExitUp starts the second tunnel, straight to an exit node. Its address is a number: nothing is looked up.
func (e *Engine) ExitUp(x machine.ExitProfile) error {
	p := x.Profile()
	at, err := netip.ParseAddrPort(p.Settings.Server.Endpoint)
	if err != nil {
		return errors.New("the exit node's address is not valid")
	}
	c, err := config(p, at)
	if err != nil {
		return err
	}
	c.Name = brand.This.Adapter + " exit"
	e.mu.Lock()
	defer e.mu.Unlock()
	shut(&e.exit)
	return start(&e.exit, c.Name, "exit", c)
}

// ExitDown stops it.
func (e *Engine) ExitDown() {
	e.mu.Lock()
	defer e.mu.Unlock()
	shut(&e.exit)
}

// ExitStats are the exit node's last handshake and the bytes since that tunnel started.
func (e *Engine) ExitStats() (at time.Time, rx, tx uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return stats(e.exit, "")
}

// configure sets routes, addresses, metric, MTU and DNS, like the official app does.
func configure(family winipcfg.AddressFamily, c *conf.Config, luid winipcfg.LUID) error {
	var routes []*winipcfg.RouteData
	var hasDefault, used bool
	mine := func(a netip.Addr) bool { return a.Is4() == (family == windows.AF_INET) }
	for _, r := range c.Peers[0].AllowedIPs {
		if !mine(r.Addr()) {
			continue
		}
		hop := netip.IPv4Unspecified()
		if r.Addr().Is6() {
			hop = netip.IPv6Unspecified()
		}
		routes = append(routes, &winipcfg.RouteData{Destination: r, NextHop: hop})
		hasDefault, used = hasDefault || r.Bits() == 0, true
	}
	for _, a := range c.Interface.Addresses {
		used = used || mine(a.Addr())
	}
	if !used {
		return nil
	}
	set := func() error {
		if len(routes) > 0 {
			if err := luid.SetRoutesForFamily(family, routes); err != nil {
				return fmt.Errorf("the routes could not be set: %w", err)
			}
		}
		if err := luid.SetIPAddressesForFamily(family, c.Interface.Addresses); err != nil {
			return fmt.Errorf("the VPN address could not be set: %w", err)
		}
		row, err := luid.IPInterface(family)
		if err != nil {
			return err
		}
		row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		row.DadTransmits = 0
		row.ManagedAddressConfigurationSupported = false
		row.OtherStatefulConfigurationSupported = false
		row.NLMTU = uint32(c.Interface.MTU)
		if hasDefault || len(c.Interface.DNS) > 0 { // the lowest: Windows asks this adapter's DNS first
			row.UseAutomaticMetric, row.Metric = false, 0
		}
		if err := row.Set(); err != nil {
			return fmt.Errorf("the MTU could not be set: %w", err)
		}
		if err := luid.SetDNS(family, c.Interface.DNS, nil); err != nil {
			return fmt.Errorf("the DNS server could not be set: %w", err)
		}
		return nil
	}
	var err error
	for range 5 { // right after Windows starts the network may not be ready
		if err = set(); !errors.Is(err, windows.ERROR_NOT_FOUND) {
			break
		}
		time.Sleep(time.Second)
	}
	return err
}

// shut removes an adapter; its routes, addresses and DNS go with it.
func shut(a **driver.Adapter) {
	if *a == nil {
		return
	}
	luid := (*a).LUID()
	// Failures are left alone on purpose: removing the adapter below takes its routes,
	// addresses and DNS with it, so nothing half-made stays behind.
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		_ = luid.FlushRoutes(family)
		_ = luid.FlushIPAddresses(family)
		_ = luid.FlushDNS(family)
	}
	_ = (*a).Close()
	*a = nil
}

// Down stops the tunnel. The rules are the machine's business.
func (e *Engine) Down() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	shut(&e.adapter)
	return nil
}

// Stats are the last handshake and the bytes since the tunnel started.
func (e *Engine) Stats() (at time.Time, rx, tx uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return stats(e.adapter, e.profile.Settings.Server.PublicKey)
}

// stats are those of the server of a tunnel: the one with this key, when the tunnel has other devices as peers too.
func stats(a *driver.Adapter, server string) (at time.Time, rx, tx uint64) {
	if a == nil {
		return
	}
	c, err := a.Configuration()
	if err != nil || c.PeerCount == 0 {
		return
	}
	p := c.FirstPeer()
	if key, ok := mesh.ParseKey(server); ok {
		for left := c.PeerCount; mesh.Key(p.PublicKey) != key; p = p.NextPeer() {
			if left--; left == 0 {
				return
			}
		}
	}
	return handshake(p), p.RxBytes, p.TxBytes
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
	key, err := conf.NewPrivateKeyFromString(p.Settings.Server.PublicKey)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.adapter == nil {
		return nil
	}
	var b driver.ConfigBuilder
	b.AppendInterface(&driver.Interface{PeerCount: 1})
	peer := &driver.Peer{Flags: driver.PeerHasPublicKey | driver.PeerHasEndpoint | driver.PeerUpdateOnly, PublicKey: *key}
	if err := peer.Endpoint.SetAddrPort(at); err != nil {
		return err
	}
	b.AppendPeer(peer)
	return e.adapter.SetConfiguration(b.Interface())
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

// Protect puts new rules in place and only then takes the old ones away, so there is never a
// moment without. When this process ends, what firewall.Keep left still holds.
func (e *Engine) Protect(r machine.Rules) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var tunnel uint64
	if e.adapter != nil {
		tunnel = uint64(e.adapter.LUID())
	}
	var exit uint64
	if e.exit != nil {
		exit = uint64(e.exit.LUID())
	}
	// First what holds without this process: it is in the rules below too, so it closes nothing that they leave open.
	kept := firewall.Keep(r)
	set, err := firewall.New(r, tunnel, exit)
	if !firewall.Replaces(set != nil, err) {
		return errors.Join(err, kept)
	}
	e.rules.Close()
	e.rules = set // nil when nothing is wanted: then nothing may stay blocked
	if dns := r.GuardsDNS(); dns != e.dns {
		e.dns = dns
		if flushDNS.Find() == nil {
			flushDNS.Call() // answers from before came from another DNS server
		}
	}
	switch {
	case kept == nil:
		return err // nil, or a warning: the rules are in place but for one
	case r.None():
		return kept // old ones may still close this PC: it is tried again every second
	}
	return firewall.Warning(fmt.Sprintf("they would not hold if the VPN service stopped: %v", kept))
}

var flushDNS = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

// NewKey makes a key pair.
func (e *Engine) NewKey() (private, public string, err error) {
	k, err := conf.NewPrivateKey()
	if err != nil {
		return "", "", errors.New("a key could not be made")
	}
	return k.String(), k.Public().String(), nil
}

// lookup finds the server's address without the tunnel: it asks the DNS servers of the PC's
// other network connections over those connections, so it also works while the VPN is stuck.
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
	best := func(r *net.Resolver) (netip.AddrPort, bool) {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		ips, err := r.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return netip.AddrPort{}, false
		}
		for _, ip := range ips {
			if ip = ip.Unmap(); ip.Is4() {
				return netip.AddrPortFrom(ip, port), true
			}
		}
		return netip.AddrPortFrom(ips[0], port), true
	}
	list, _ := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludeGateways)
	// IPv4 first; some networks only have an IPv6 DNS server, and Windows itself may not ask it now.
	for _, six := range []bool{false, true} {
		for _, a := range list {
			if a.OperStatus != winipcfg.IfOperStatusUp || a.FirstGatewayAddress == nil || ownAdapter(a) {
				continue
			}
			for d := a.FirstDNSServerAddress; d != nil; d = d.Next {
				server, ok := netip.AddrFromSlice(d.Address.IP())
				if server = server.Unmap(); !ok || server.Is6() != six || siteLocal.Contains(server) {
					continue
				}
				if at, ok := best(over(a, server)); ok {
					return at, nil
				}
			}
		}
	}
	if at, ok := best(net.DefaultResolver); ok {
		return at, nil
	}
	return netip.AddrPort{}, errors.New("no answer from DNS")
}

// ownAdapter says whether it is one of this app's two tunnels.
func ownAdapter(a *winipcfg.IPAdapterAddresses) bool {
	name := a.AdapterName()
	return name == adapterGUID("adapter").String() || name == adapterGUID("exit").String()
}

// siteLocal are made-up servers Windows lists when a network gives no IPv6 DNS.
var siteLocal = netip.MustParsePrefix("fec0::/10")

// over is a resolver that asks one DNS server over one adapter.
func over(a *winipcfg.IPAdapterAddresses, server netip.Addr) *net.Resolver {
	const unicastIf = 31 // IP_UNICAST_IF and IPV6_UNICAST_IF
	index, level, kind := a.IPv6IfIndex, windows.IPPROTO_IPV6, "6"
	if server.Is4() { // here the index is in network byte order
		index, level, kind = a.IfIndex<<24|a.IfIndex<<8&0xff0000|a.IfIndex>>8&0xff00|a.IfIndex>>24, windows.IPPROTO_IP, "4"
	} else if server.IsLinkLocalUnicast() {
		server = server.WithZone(strconv.FormatUint(uint64(index), 10))
	}
	dialer := net.Dialer{Timeout: 2 * time.Second, Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		outer := c.Control(func(fd uintptr) {
			err = windows.SetsockoptInt(windows.Handle(fd), level, unicastIf, int(int32(index)))
		})
		return errors.Join(outer, err)
	}}
	to := netip.AddrPortFrom(server, 53).String()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		if network[:3] == "tcp" {
			return dialer.DialContext(ctx, "tcp"+kind, to)
		}
		return dialer.DialContext(ctx, "udp"+kind, to)
	}}
}
