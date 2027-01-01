package ui

import (
	"slices"
	"testing"

	"wintray/internal/core"
	"wintray/internal/vpn/wire"
)

func TestShareSteps(t *testing.T) {
	const net, key = "192.168.1.0/24", "K"
	link := wire.ShareLink{PublicKey: "S", Endpoint: "10.8.0.1:51901", Address: "198.18.240.6"}
	on := func(l *wire.ShareLink) *wire.Status {
		return &wire.Status{Phase: "active", Share: &wire.ShareStatus{Net: net, Key: key, Link: l}}
	}
	lan := func(state, network, key string, l wire.ShareLink) *core.LAN {
		return &core.LAN{State: state, Net: network, Key: key, PublicKey: l.PublicKey, Endpoint: l.Endpoint, Address: l.Address}
	}
	offer := shareStep{Offer: true, Net: net, Key: key}
	for name, tc := range map[string]struct {
		lan  *core.LAN
		vpn  *wire.Status
		want shareStep
		link *wire.ShareLink
	}{
		"an old server":              {nil, on(nil), shareStep{}, nil},
		"nothing":                    {lan("off", "", "", wire.ShareLink{}), &wire.Status{Phase: "active"}, shareStep{}, nil},
		"switched off without it":    {lan("on", net, key, link), &wire.Status{Phase: "active"}, shareStep{Offer: true}, nil},
		"switched on without it":     {lan("off", "", "", wire.ShareLink{}), on(nil), offer, nil},
		"another network before":     {lan("on", "10.0.0.0/24", key, link), on(nil), offer, nil},
		"another key":                {lan("on", net, "old", link), on(nil), offer, nil},
		"waiting":                    {lan("asked", net, key, wire.ShareLink{}), on(nil), shareStep{}, nil},
		"allowed":                    {lan("on", net, key, link), on(nil), shareStep{}, &link},
		"both know":                  {lan("on", net, key, link), on(&link), shareStep{}, nil},
		"no longer allowed":          {lan("refused", net, key, wire.ShareLink{}), on(&link), shareStep{}, &wire.ShareLink{}},
		"allowed, but the link lags": {lan("on", net, key, wire.ShareLink{}), on(&link), shareStep{}, nil},
	} {
		got := nextShareStep(tc.lan, tc.vpn)
		if (got.Link == nil) != (tc.link == nil) || got.Link != nil && *got.Link != *tc.link {
			t.Errorf("%s: link %+v", name, got.Link)
		}
		if got.Link = nil; got != tc.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestNewNetworks(t *testing.T) {
	old, more := []string{"10.8.0.0/24"}, []string{"10.8.0.0/24", "192.168.0.0/23"}
	s := &core.Status{Me: core.Me{DirectExit: "PIA", Networks: more}}
	v := &wire.Status{Connected: true, Exit: "PIA", Networks: old}
	if got := newNetworks(s, true, v); !slices.Equal(got, more) {
		t.Error(got)
	}
	if v.Networks = more; newNetworks(s, true, v) != nil {
		t.Error("told twice")
	}
	v.Networks, v.Exit = old, "another"
	if newNetworks(s, true, v) != nil || newNetworks(s, false, v) != nil || newNetworks(nil, true, nil) != nil {
		t.Error("told without a reason")
	}
}

// It is switched on by itself, once, and said again only when this PC is somewhere else. Who said no keeps it off.
func TestOtherDevicesByThemselves(t *testing.T) {
	no, yes := false, true
	nas := []wire.Peer{{Address: "10.8.0.3", PublicKey: "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Endpoint: "198.51.101.9:51820"}}
	vpn := func(local string, peers []wire.Peer) *wire.Status {
		return &wire.Status{Phase: "active", Reaches: true, Local: local, Peers: peers}
	}
	old, off := vpn("192.168.1.5:4", nas), vpn("192.168.1.5:4", nil)
	old.PeersOld, off.DirectOff = true, true
	for _, c := range []struct {
		what string
		me   core.Me
		vpn  *wire.Status
		want peersStep
	}{
		{"nobody said anything", core.Me{PeerToPeerSaid: &no}, vpn("192.168.1.5:4", nil), peersStep{Say: true, On: true}},
		{"said, and the server names one", core.Me{PeerToPeerSaid: &yes, PeerToPeer: true, PeerLocal: "192.168.1.5:4", Peers: nas}, vpn("192.168.1.5:4", nil), peersStep{Tell: true}},
		{"all is done", core.Me{PeerToPeerSaid: &yes, PeerToPeer: true, PeerLocal: "192.168.1.5:4", Peers: nas}, vpn("192.168.1.5:4", nas), peersStep{}},
		{"on another network", core.Me{PeerToPeerSaid: &yes, PeerToPeer: true, PeerLocal: "192.168.1.5:4"}, vpn("10.0.0.5:4", nil), peersStep{Say: true, On: true}},
		{"on no network for a moment", core.Me{PeerToPeerSaid: &yes, PeerToPeer: true, PeerLocal: "192.168.1.5:4"}, vpn("", nil), peersStep{}},
		{"switched off", core.Me{PeerToPeerSaid: &yes, PeerLocal: ""}, vpn("192.168.1.5:4", nil), peersStep{}},
		{"switched off while it had some", core.Me{PeerToPeerSaid: &yes}, vpn("192.168.1.5:4", nas), peersStep{Tell: true}},
		{"told a minute ago", core.Me{PeerToPeerSaid: &yes, PeerToPeer: true, PeerLocal: "192.168.1.5:4", Peers: nas}, old, peersStep{Tell: true}},
		{"one that cannot be tried", core.Me{PeerToPeerSaid: &yes, PeerToPeer: true, PeerLocal: "192.168.1.5:4", Peers: append([]wire.Peer{{Address: "nonsense"}}, nas...)}, vpn("192.168.1.5:4", nas), peersStep{}},
		{"switched off on this PC", core.Me{PeerToPeerSaid: &yes, PeerToPeer: true, Peers: nas}, off, peersStep{Say: true}},
		{"and the server knows it", core.Me{PeerToPeerSaid: &yes, Peers: nas}, off, peersStep{}},
		{"switched off before anything was said", core.Me{PeerToPeerSaid: &no}, off, peersStep{}},
		{"a server from before", core.Me{}, vpn("192.168.1.5:4", nil), peersStep{}},
		{"a service that cannot", core.Me{PeerToPeerSaid: &no}, &wire.Status{Phase: "active"}, peersStep{}},
	} {
		s := &core.Status{Me: c.me}
		if got := nextPeersStep(s, true, c.vpn); got != c.want {
			t.Errorf("%s: %+v", c.what, got)
		}
		if got := nextPeersStep(s, false, c.vpn); got != (peersStep{}) {
			t.Errorf("%s, and the server does not answer: %+v", c.what, got)
		}
	}
	s := &core.Status{Me: core.Me{PeerToPeerSaid: &no}}
	if now := saidPeers(s, true, "192.168.1.5:4"); nextPeersStep(now, true, vpn("192.168.1.5:4", nil)) != (peersStep{}) || *s.Me.PeerToPeerSaid {
		t.Errorf("said, and it would be said again: %+v", now.Me)
	}
	s.Me.PeerToPeer, s.Me.PeerToPeerSaid, s.Me.Peers = true, &yes, nas
	if now := saidPeers(s, false, ""); nextPeersStep(now, true, vpn("192.168.1.5:4", nil)) != (peersStep{}) {
		t.Errorf("a no, and the devices from before would be handed back: %+v", now.Me)
	}
}
