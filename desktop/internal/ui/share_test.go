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
