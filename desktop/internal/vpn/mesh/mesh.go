// Package mesh decides how this PC reaches the other devices of the VPN without the server in between, the same on every system.
//
// Each is a second peer of the tunnel to the server, on the same port: the address that the server hears a device from is then the one
// that another device reaches it at, when the routers on both sides let that be. Two devices behind the same router find each other on
// the network there. Nothing is sent that way before the other device has answered on it, and nothing any more once it is quiet: then
// the server carries it, as it always did.
//
// WireGuard takes what comes from an address only from the peer that the address goes to. So both devices have to change the way at
// about the same time, or one of them is not heard. That is why each says something every few seconds while the way is used, and why a
// device that gives it up does not listen there either: the other one then hears nothing, and gives it up too.
package mesh

import (
	"encoding/base64"
	"net/netip"
	"time"

	"wintray/internal/vpn/wire"
)

const (
	Alive = 25 * time.Second // WireGuard keeps the way through the routers open with this. It is silent while the other side speaks
	say   = 5 * time.Second  // so this is how often a word is said to a device that is reached so
	quiet = 20 * time.Second // without a word in this time it is reached through the server again
	pause = 30 * time.Second // and not tried for this long, so that the other device notices it too
	try   = 15 * time.Second // one address is tried for this long, then the next. By the clock, so that both sides try the same at once

	// A device that does not answer is tried for patience, and then only in the first window of every round. By the clock too: most
	// routers let the other side in only while both try.
	patience = 5 * time.Minute
	round    = 10 * time.Minute
	window   = 2 * time.Minute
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
	Endpoint netip.AddrPort // where it is tried, when that changes
	Say      bool           // a word is said to it now
}

// other is what is known of a device from one look to the next.
type other struct {
	endpoint, local string    // where the server said it is
	since           time.Time // it has been tried since then
	rest            time.Time // it is not tried before this
	bytes           uint64    // received from it so far
	heard           time.Time // when that last grew
	said            time.Time // when a word was last said to it
}

// Plan is what is known from one look to the next. Only the devices in it are ever taken away from the tunnel.
type Plan struct{ devices map[Key]*other }

// ParseKey reads a key as WireGuard writes it.
func ParseKey(text string) (k Key, ok bool) {
	b, err := base64.StdEncoding.DecodeString(text)
	return k, err == nil && copy(k[:], b) == len(k) && len(b) == len(k)
}

// Empty is whether there is nothing to look after.
func (p *Plan) Empty() bool { return len(p.devices) == 0 }

// Look says what to change in the tunnel, and the addresses that go to their device directly after it. server is never touched,
// whatever want says.
func (p *Plan) Look(want []wire.Peer, have []Have, server Key, now time.Time) (change []Change, direct []string) {
	if p.devices == nil {
		p.devices = map[Key]*other{}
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
		wanted[key] = true
		if near, err := netip.ParseAddrPort(w.Local); err == nil && now.Unix()/int64(try.Seconds())%2 == 0 {
			at = near
		}
		c, answers := p.one(key, w, there, at, now)
		if answers && !there[key].Routed {
			c.Route = ip
		}
		if c != (Change{Key: key}) {
			change = append(change, c)
		}
		if answers {
			direct = append(direct, ip.String())
		}
	}
	var gone []Change
	for key := range p.devices {
		if wanted[key] {
			continue
		}
		if _, known := there[key]; known { // said again until it is gone: once may have failed
			gone = append(gone, Change{Key: key, Remove: true})
		} else {
			delete(p.devices, key)
		}
	}
	return append(gone, change...), direct // first who may not be here any more, whatever becomes of the others
}

// one looks at one device: what to change, and whether it is reached without the server.
func (p *Plan) one(key Key, w wire.Peer, there map[Key]Have, at netip.AddrPort, now time.Time) (c Change, answers bool) {
	c.Key = key
	d := p.devices[key]
	if d == nil {
		d = &other{}
		p.devices[key] = d
	}
	if d.endpoint != w.Endpoint || d.local != w.Local { // somewhere else, or new: there it may work
		d.endpoint, d.local, d.since = w.Endpoint, w.Local, now
	}
	h, known := there[key]
	if !known {
		d.bytes, d.heard, d.said = 0, time.Time{}, time.Time{}
		if d.resting(now) {
			return c, false
		}
		c.Add, c.Endpoint = true, at
		return c, false
	}
	if h.Received != d.bytes {
		d.bytes, d.heard = h.Received, now
	}
	answers = !d.heard.IsZero() && now.Sub(d.heard) < quiet && h.Handshake.Unix() > 0 && now.Sub(h.Handshake) < 3*time.Minute
	switch {
	case answers:
		if d.since = now; now.Sub(d.said) >= say {
			c.Say, d.said = true, now
		}
	case h.Routed:
		c.Remove, d.rest, d.since = true, now.Add(pause), now.Add(pause)
	case d.resting(now):
		c.Remove = true
	case h.Endpoint != at: // while it answers, WireGuard follows it by itself
		c.Endpoint = at
	}
	return c, answers
}

// resting is whether a device that does not answer is left alone for now.
func (d *other) resting(now time.Time) bool {
	return now.Before(d.rest) || now.Sub(d.since) > patience && now.Unix()%int64(round.Seconds()) >= int64(window.Seconds())
}
