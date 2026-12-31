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

// directSeen is how long ago a device may have been heard and still be at the same address.
const directSeen = 3 * time.Minute

// WantDirect is the device's side: it wants such a way, or no longer.
func WantDirect(ctx context.Context, op OpContext, on bool) (map[string]any, error) {
	device := op.AppToken.Device
	if err := op.ownDevice(ctx, device); err != nil {
		return nil, err
	}
	was := truthy(op.Meta.Load()[device]["peer_to_peer"])
	if was != on {
		if err := op.Meta.Set(device, func(e map[string]any) {
			if delete(e, "peer_to_peer"); on {
				e["peer_to_peer"] = true
			}
		}); err != nil {
			return nil, helperFailed(err)
		}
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
	at, now := map[string]string{}, time.Now().Unix()
	for _, p := range rows(snap["peers"]) {
		if seen := asInt64(p["handshake"]); seen > 0 && now-seen < int64(directSeen.Seconds()) {
			at[str(p["pubkey"])] = str(p["endpoint"])
		}
	}
	for _, c := range clients {
		name, key := str(c["name"]), str(c["pubkey"])
		if name == device || !truthy(c["enabled"]) || !truthy(meta[name]["peer_to_peer"]) || !r.may(device, name) || !r.may(name, device) {
			continue
		}
		ip, err := netip.ParseAddr(str(c["ip"]))
		where, err2 := netip.ParseAddrPort(at[key])
		if err != nil || err2 != nil || !ip.Is4() || slices.ContainsFunc(notGlobal, func(n netip.Prefix) bool { return n.Contains(where.Addr()) }) {
			continue // not there now, or behind the same router as this server: there the way through this server is the short one
		}
		peers = append(peers, map[string]any{"address": ip.String(), "public_key": key, "endpoint": where.String()})
	}
	return peers, true
}
