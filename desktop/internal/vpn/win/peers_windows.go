package win

import (
	"net/netip"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/driver"

	"wintray/internal/vpn/mesh"
	"wintray/internal/vpn/wire"
)

// peerChange is one change as the driver takes it, with the address that goes to the device, if one does.
func peerChange(c mesh.Change) (*driver.Peer, *driver.AllowedIP, error) {
	p := &driver.Peer{Flags: driver.PeerHasPublicKey, PublicKey: c.Key}
	switch {
	case c.Remove:
		p.Flags |= driver.PeerRemove
		return p, nil, nil
	case c.Add:
		p.Flags |= driver.PeerHasPersistentKeepalive | driver.PeerReplaceAllowedIPs
		p.PersistentKeepalive = uint16(mesh.Alive / time.Second)
	default:
		p.Flags |= driver.PeerUpdateOnly
	}
	if c.Endpoint.IsValid() {
		p.Flags |= driver.PeerHasEndpoint
		if err := p.Endpoint.SetAddrPort(c.Endpoint); err != nil {
			return nil, nil, err
		}
	}
	if c.Unroute || c.Route.IsValid() {
		p.Flags |= driver.PeerReplaceAllowedIPs
	}
	if !c.Route.IsValid() {
		return p, nil, nil
	}
	p.AllowedIPsCount = 1
	a := &driver.AllowedIP{AddressFamily: windows.AF_INET, Cidr: 32}
	if c.Route.Is6() {
		a.AddressFamily, a.Cidr = windows.AF_INET6, 128
	}
	copy(a.Address[:], c.Route.AsSlice())
	return p, a, nil
}

// Peers is machine.Direct.
func (e *Engine) Peers(want []wire.Peer) (direct []string, here netip.AddrPort, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.adapter == nil {
		return nil, here, nil
	}
	now, err := e.adapter.Configuration()
	if err != nil {
		return nil, here, err
	}
	here = netip.AddrPortFrom(e.home.now().Own, now.ListenPort)
	if len(want) == 0 && e.peers.Empty() {
		return nil, here, nil
	}
	var have []mesh.Have
	for i, p := uint32(0), now.FirstPeer(); i < now.PeerCount; i++ {
		at := p.Endpoint.AddrPort()
		have = append(have, mesh.Have{Key: p.PublicKey, Endpoint: netip.AddrPortFrom(at.Addr().Unmap(), at.Port()), Handshake: handshake(p),
			Received: p.RxBytes, Routed: p.AllowedIPsCount > 0})
		if i+1 < now.PeerCount { // after the last one there is nothing to point at
			p = p.NextPeer()
		}
	}
	server, _ := mesh.ParseKey(e.profile.Settings.Server.PublicKey)
	change, direct := e.peers.Look(want, have, server, time.Now())
	if len(change) == 0 {
		return direct, here, nil
	}
	var b driver.ConfigBuilder
	b.AppendInterface(&driver.Interface{PeerCount: uint32(len(change))}) //nolint:gosec // at most 128
	for _, c := range change {
		p, a, err := peerChange(c)
		if err != nil {
			return nil, here, err
		}
		b.AppendPeer(p)
		if a != nil {
			b.AppendAllowedIP(a)
		}
	}
	return direct, here, e.adapter.SetConfiguration(b.Interface())
}

// handshake is when a peer last proved who it is; zero: never.
func handshake(p *driver.Peer) time.Time {
	if p.LastHandshake == 0 {
		return time.Time{}
	}
	ft := windows.Filetime{LowDateTime: uint32(p.LastHandshake), HighDateTime: uint32(p.LastHandshake >> 32)} // 100 ns since 1601
	return time.Unix(0, ft.Nanoseconds())
}
