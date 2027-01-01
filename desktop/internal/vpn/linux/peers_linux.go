package linux

import (
	"net"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"wintray/internal/vpn/mesh"
	"wintray/internal/vpn/wire"
)

// peerConfig is one change as WireGuard takes it.
func peerConfig(c mesh.Change) wgtypes.PeerConfig {
	p := wgtypes.PeerConfig{PublicKey: wgtypes.Key(c.Key), Remove: c.Remove, UpdateOnly: !c.Add && !c.Remove, ReplaceAllowedIPs: c.Add || c.Unroute || c.Route.IsValid()}
	if c.Add {
		alive := mesh.Alive
		p.PersistentKeepaliveInterval = &alive
	}
	if c.Route.IsValid() {
		p.AllowedIPs = []net.IPNet{{IP: c.Route.AsSlice(), Mask: net.CIDRMask(c.Route.BitLen(), c.Route.BitLen())}}
	}
	if c.Endpoint.IsValid() {
		p.Endpoint = net.UDPAddrFromAddrPort(c.Endpoint)
	}
	return p
}

// Peers is machine.Direct.
func (e *Engine) Peers(want []wire.Peer) (direct []string, here netip.AddrPort, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.on {
		return nil, here, nil
	}
	w, err := wgctrl.New()
	if err != nil {
		return nil, here, err
	}
	defer w.Close()
	d, err := w.Device(Adapter)
	if err != nil {
		return nil, here, err
	}
	here = netip.AddrPortFrom(e.home.now().Own, uint16(d.ListenPort)) //nolint:gosec // a port
	if len(want) == 0 && e.peers.Empty() {
		return nil, here, nil
	}
	have := make([]mesh.Have, 0, len(d.Peers))
	for _, p := range d.Peers {
		h := mesh.Have{Key: mesh.Key(p.PublicKey), Handshake: p.LastHandshakeTime, Received: uint64(p.ReceiveBytes), Routed: len(p.AllowedIPs) > 0} //nolint:gosec // never below 0
		if p.Endpoint != nil {
			at := p.Endpoint.AddrPort()
			h.Endpoint = netip.AddrPortFrom(at.Addr().Unmap(), at.Port())
		}
		have = append(have, h)
	}
	server, _ := mesh.ParseKey(e.profile.Settings.Server.PublicKey)
	change, direct := e.peers.Look(want, have, server, time.Now())
	if len(change) == 0 {
		return direct, here, nil
	}
	peers := make([]wgtypes.PeerConfig, 0, len(change))
	for _, c := range change {
		peers = append(peers, peerConfig(c))
	}
	return direct, here, w.ConfigureDevice(Adapter, wgtypes.Config{Peers: peers})
}
