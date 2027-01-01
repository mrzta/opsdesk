// Package mesh decides how this PC reaches the other devices of the VPN without the server in between, the same on every system.
//
// Each is a second peer of the tunnel to the server, on the same port: the address that the server hears a device from is then the one
// that another device reaches it at, when the routers on both sides let that be. Two devices behind the same router find each other on
// the network there. Nothing is sent that way before the other device has answered on it, and nothing any more once it is quiet: then
// the server carries it, as it always did.
package mesh

import (
	"encoding/base64"
	"net/netip"
	"time"

	"wintray/internal/vpn/wire"
)

const (
	Alive = 25 * time.Second // each side says something this often
	quiet = 70 * time.Second // without a word in this time it is reached through the server again
	try   = 15 * time.Second // one address is tried for this long, then the next. By the clock, so that both sides try the same at once
)

// Key is a public key.
type Key [32]byte

// Have is a peer that the tunnel has now.
type Have struct {
	Key       Key
	Endpoint  netip.AddrPort
	Handshake time.Time // zero: never
	Received  uint64
	Routed    bool // its address goes to it
}

// Change is what to do with one peer.
type Change struct {
	Key      Key
	Add      bool           // it is new: with Alive, and nothing goes to it
	Remove   bool           // it goes
	Route    netip.Addr     // this address goes to it from now on
	Unroute  bool           // nothing goes to it any more
	Endpoint netip.AddrPort // where it is tried, when that changes
}

// heard is how much was received from a device, and when that last grew.
type heard struct {
	bytes uint64
	at    time.Time
}

// Plan is what is known from one look to the next.
type Plan struct {
	ours map[Key]bool // the peers that this was told of: only those are ever taken away
	seen map[Key]heard
}

// ParseKey reads a key as WireGuard writes it.
func ParseKey(text string) (k Key, ok bool) {
	b, err := base64.StdEncoding.DecodeString(text)
	return k, err == nil && copy(k[:], b) == len(k) && len(b) == len(k)
}

// Empty is whether there is nothing to look after.
func (p *Plan) Empty() bool { return len(p.ours) == 0 }

// Look says what to change in the tunnel, and the addresses that go to their device directly after it. server is never touched,
// whatever want says.
func (p *Plan) Look(want []wire.Peer, have []Have, server Key, now time.Time) (change []Change, direct []string) {
	if p.ours == nil {
		p.ours, p.seen = map[Key]bool{}, map[Key]heard{}
	}
	there, wanted := map[Key]Have{}, map[Key]bool{}
	for _, h := range have {
		there[h.Key] = h
	}
	for _, w := range want {
		key, ok := ParseKey(w.PublicKey)
		ip, err := netip.ParseAddr(w.Address)
		at, err2 := netip.ParseAddrPort(w.Endpoint)
		if !ok || err != nil || err2 != nil || key == server {
			continue
		}
		if near, err := netip.ParseAddrPort(w.Local); err == nil && now.Unix()/int64(try.Seconds())%2 == 0 {
			at = near
		}
		wanted[key], p.ours[key] = true, true
		h, known := there[key]
		if !known {
			delete(p.seen, key)
			change = append(change, Change{Key: key, Add: true, Endpoint: at})
			continue
		}
		was := p.seen[key]
		if h.Received != was.bytes || was.at.IsZero() {
			was = heard{h.Received, now}
			if h.Received == 0 {
				was.at = time.Time{}
			}
			p.seen[key] = was
		}
		answers := !was.at.IsZero() && now.Sub(was.at) < quiet && h.Handshake.Unix() > 0 && now.Sub(h.Handshake) < 3*time.Minute
		c := Change{Key: key, Unroute: !answers && h.Routed}
		if answers && !h.Routed {
			c.Route = ip
		}
		if !answers && h.Endpoint != at { // while it answers, WireGuard follows it by itself
			c.Endpoint = at
		}
		if c != (Change{Key: key}) {
			change = append(change, c)
		}
		if answers {
			direct = append(direct, ip.String())
		}
	}
	for key := range p.ours {
		if !wanted[key] {
			delete(p.ours, key)
			delete(p.seen, key)
			if _, known := there[key]; known {
				change = append(change, Change{Key: key, Remove: true})
			}
		}
	}
	return change, direct
}
