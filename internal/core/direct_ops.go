package core

import (
	"context"
	"net/netip"
	"slices"
	"time"
)

// Two devices can talk to each other without this server in between: each is told the other's public key and the address on the
// internet from which the other reaches this server. They try that way themselves, and go on through this server when it does not
// work. A device is told only of devices that it may reach, that may reach it, and that want this too: what the rules here forbid
// must not be possible past this server either.

// An app that can do it says so by itself, and with it where the device is on its own network. That is told only to a device behind the
// same router: two PCs in one house find each other there.

// directSeen is how long ago a device may have been heard and still be tried at the same address. WireGuard proves who a device is every
// two minutes at most while it says something, so this is well over that: a device that is left out for a moment loses its way to others.
const directSeen = 10 * time.Minute

// WantDirect is the device's side: it wants such a way, or no longer. A no is kept too: an app says yes only while nobody said anything.
func WantDirect(ctx context.Context, op OpContext, on bool, local string) (map[string]any, error) {
	device := op.AppToken.Device
	if err := op.ownDevice(ctx, device); err != nil {
		return nil, err
	}
	if at, err := netip.ParseAddrPort(local); !on || err != nil || at.Port() == 0 || !at.Addr().Is4() || !at.Addr().IsPrivate() {
		local = ""
	}
	e := op.Meta.Load()[device]
	was, said := e["peer_to_peer"].(bool)
	if !said || was != on || str(e["peer_local"]) != local {
		if !op.AppTokens.TakeChange("direct", op.AppToken.ID) {
			return nil, errManyChanges
		}
		if err := op.Meta.Set(device, func(e map[string]any) {
			e["peer_to_peer"] = on
			if delete(e, "peer_local"); local != "" {
				e["peer_local"] = local
			}
		}); err != nil {
			return nil, helperFailed(err)
		}
	}
	if !said || was != on {
		op.logFor("peer_to_peer", device, map[bool]string{true: "on", false: "off"}[on])
	}
	return map[string]any{"on": on}, nil
}

// peersFor are the devices that this one may try to reach by itself, and whether it wants that at all.
func (o OpContext) peersFor(ctx context.Context, device string) (peers []map[string]any, wants bool) {
	peers = []map[string]any{}
	meta := o.Meta.Load()
	if wants = truthy(meta[device]["peer_to_peer"]); !wants {
		return peers, false
	}
	snap, err := o.Snapshot(ctx)
	if err != nil {
		return peers, true
	}
	clients := rows(snap["clients"])
	known, _ := o.Meta.Devices(ctx, snap, false)
	r, err := o.rules(ctx, clients, known)
	if err != nil {
		return peers, true
	}
	at, now, mine := map[string]string{}, time.Now().Unix(), netip.AddrPort{}
	for _, p := range rows(snap["peers"]) {
		if seen := asInt64(p["handshake"]); seen > 0 && now-seen < int64(directSeen.Seconds()) {
			at[str(p["pubkey"])] = str(p["endpoint"])
		}
	}
	for _, c := range clients {
		if str(c["name"]) == device {
			mine, _ = netip.ParseAddrPort(at[str(c["pubkey"])])
		}
	}
	if !onInternet(mine.Addr()) {
		return peers, true // the others are not told of this one either, and one side alone cannot find the other
	}
	for _, c := range clients {
		name, key := str(c["name"]), str(c["pubkey"])
		if name == device || !truthy(c["enabled"]) || !truthy(meta[name]["peer_to_peer"]) || !r.may(device, name) || !r.may(name, device) {
			continue
		}
		ip, err := netip.ParseAddr(str(c["ip"]))
		where, err2 := netip.ParseAddrPort(at[key])
		if err != nil || err2 != nil || !ip.Is4() || !onInternet(where.Addr()) {
			continue // not there now, or behind the same router as this server: there the way through this server is the short one
		}
		p := map[string]any{"address": ip.String(), "public_key": key, "endpoint": where.String()}
		if local := str(meta[name]["peer_local"]); local != "" && sameRouter(mine.Addr(), where.Addr()) {
			p["local"] = local
		}
		peers = append(peers, p)
	}
	return peers, true
}

// onInternet is whether an address is one of the internet.
func onInternet(a netip.Addr) bool {
	return a.IsValid() && !slices.ContainsFunc(notGlobal, func(n netip.Prefix) bool { return n.Contains(a) })
}

// sameRouter is whether two devices are heard from the same place: one address, or with IPv6 one network of a house.
func sameRouter(a, b netip.Addr) bool {
	if a, b = a.Unmap(), b.Unmap(); !a.IsValid() || a.Is4() || b.Is4() {
		return a.IsValid() && a == b
	}
	house, err := a.Prefix(64)
	return err == nil && house.Contains(b)
}
