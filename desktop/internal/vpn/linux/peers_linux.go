package linux

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"wintray/internal/vpn/mesh"
	"wintray/internal/vpn/wire"
)

// peerConfig is one change as WireGuard takes it.
func peerConfig(c mesh.Change) wgtypes.PeerConfig {
	p := wgtypes.PeerConfig{PublicKey: wgtypes.Key(c.Key), Remove: c.Remove, UpdateOnly: !c.Add && !c.Remove, ReplaceAllowedIPs: c.Add || c.Route.IsValid()}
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

// word says a word to a device at once: WireGuard does that when this is switched on, so it is switched off before.
func word(k mesh.Key) []wgtypes.PeerConfig {
	off, alive := time.Duration(0), mesh.Alive
	return []wgtypes.PeerConfig{{PublicKey: wgtypes.Key(k), UpdateOnly: true, PersistentKeepaliveInterval: &off},
		{PublicKey: wgtypes.Key(k), UpdateOnly: true, PersistentKeepaliveInterval: &alive}}
}

// only is the table that holds what comes from other devices to the addresses that this PC has in the VPN. The server hands over nothing
// else. Another device that reaches this PC without it could ask for more: for a container here, or for a network that this PC routes.
var only = &nftables.Table{Name: table + "_direct", Family: nftables.TableFamilyINet}

// guard writes it. It looks before the kernel's own address translation does: the answers to a container come to this PC's address.
func guard(addresses []string) error {
	c := &nftables.Conn{}
	c.AddTable(only)
	c.DelTable(only)
	t := c.AddTable(only)
	first := c.AddChain(&nftables.Chain{Name: "coming", Table: t, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityRaw})
	for _, line := range onlyHere(addresses) {
		c.AddRule(&nftables.Rule{Table: t, Chain: first, Exprs: line})
	}
	if err := c.Flush(); err != nil {
		return fmt.Errorf("the firewall did not take the rule for other devices: %w", err)
	}
	return nil
}

func unguard() error {
	c := &nftables.Conn{}
	c.AddTable(only) // so that there is one to delete
	c.DelTable(only)
	return c.Flush()
}

// onlyHere are its lines. The first one that fits decides.
func onlyHere(addresses []string) (out [][]expr.Any) {
	name := make([]byte, 16)
	copy(name, Adapter)
	for _, a := range addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			one := netip.PrefixFrom(p.Addr(), p.Addr().BitLen())
			out = append(out, slices.Concat(meta(expr.MetaKeyIIFNAME, name), address(one, false), accept))
		}
	}
	return append(out, append(meta(expr.MetaKeyIIFNAME, name), &expr.Verdict{Kind: expr.VerdictDrop}))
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
	if !e.guarded {
		if err := guard(e.profile.Settings.Addresses); err != nil {
			return nil, here, err
		}
		e.guarded = true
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
		if c.Say {
			peers = append(peers, word(c.Key)...)
		}
	}
	return direct, here, w.ConfigureDevice(Adapter, wgtypes.Config{Peers: peers})
}
