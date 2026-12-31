package linux

import (
	"net"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"wintray/internal/vpn/wire"
)

// Other devices of the VPN without the server in between. Each is a second peer of the tunnel to the server, on the same port: the
// address that the server hears a device from is then the one that another device reaches it at, when the routers on both sides let
// that be. Nothing is sent that way before the other device has answered on it, and nothing any more once it is quiet: then the
// server carries it, as it always did.

const (
	peerAlive = 25 * time.Second // each side says something this often
	peerQuiet = 70 * time.Second // without a word in this time it is reached through the server again
)

// heard is what was last received from a device, and when that last grew.
type heard struct {
	bytes int64
	at    time.Time
}

// peerPlan is what to change in the tunnel, and the addresses that go to their device directly after it. ours are the keys that
// this was told of before: only those are taken away. seen is kept from one time to the next.
func peerPlan(want []wire.Peer, have []wgtypes.Peer, ours map[wgtypes.Key]bool, seen map[wgtypes.Key]heard, now time.Time) (change []wgtypes.PeerConfig, direct []string) {
	there, wanted := map[wgtypes.Key]wgtypes.Peer{}, map[wgtypes.Key]bool{}
	for _, p := range have {
		there[p.PublicKey] = p
	}
	alive := peerAlive
	for _, w := range want {
		key, err := wgtypes.ParseKey(w.PublicKey)
		ip, err2 := netip.ParseAddr(w.Address)
		at, err3 := netip.ParseAddrPort(w.Endpoint)
		if err != nil || err2 != nil || err3 != nil {
			continue
		}
		wanted[key], ours[key] = true, true
		told, only := net.UDPAddrFromAddrPort(at), []net.IPNet{{IP: ip.AsSlice(), Mask: net.CIDRMask(32, 32)}}
		p, known := there[key]
		if !known {
			delete(seen, key)
			change = append(change, wgtypes.PeerConfig{PublicKey: key, Endpoint: told, PersistentKeepaliveInterval: &alive, ReplaceAllowedIPs: true})
			continue
		}
		was := seen[key]
		if p.ReceiveBytes != was.bytes || was.at.IsZero() {
			was = heard{p.ReceiveBytes, now}
			if p.ReceiveBytes == 0 {
				was.at = time.Time{}
			}
			seen[key] = was
		}
		answers := !was.at.IsZero() && now.Sub(was.at) < peerQuiet && p.LastHandshakeTime.Unix() > 0 && now.Sub(p.LastHandshakeTime) < 3*time.Minute
		c := wgtypes.PeerConfig{PublicKey: key, UpdateOnly: true}
		switch routed := len(p.AllowedIPs) > 0; {
		case answers && !routed:
			c.ReplaceAllowedIPs, c.AllowedIPs = true, only
		case !answers && routed:
			c.ReplaceAllowedIPs = true
		}
		if !answers && (p.Endpoint == nil || p.Endpoint.String() != told.String()) {
			c.Endpoint = told // it moved, and the server knows where to
		}
		if c.ReplaceAllowedIPs || c.Endpoint != nil {
			change = append(change, c)
		}
		if answers {
			direct = append(direct, ip.String())
		}
	}
	for key := range ours {
		if !wanted[key] {
			delete(ours, key)
			delete(seen, key)
			if _, known := there[key]; known {
				change = append(change, wgtypes.PeerConfig{PublicKey: key, Remove: true})
			}
		}
	}
	return change, direct
}

// Peers is machine.Direct.
func (e *Engine) Peers(want []wire.Peer) ([]string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.on {
		return nil, nil
	}
	if e.peers == nil {
		e.peers, e.heard = map[wgtypes.Key]bool{}, map[wgtypes.Key]heard{}
	}
	if len(want) == 0 && len(e.peers) == 0 {
		return nil, nil
	}
	w, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	defer w.Close()
	d, err := w.Device(Adapter)
	if err != nil {
		return nil, err
	}
	// Never the server itself, whatever is said here.
	server, _ := wgtypes.ParseKey(e.profile.Settings.Server.PublicKey)
	mine := want[:0:0]
	for _, p := range want {
		if key, err := wgtypes.ParseKey(p.PublicKey); err == nil && key != server {
			mine = append(mine, p)
		}
	}
	change, direct := peerPlan(mine, d.Peers, e.peers, e.heard, time.Now())
	if len(change) == 0 {
		return direct, nil
	}
	return direct, w.ConfigureDevice(Adapter, wgtypes.Config{Peers: change})
}
