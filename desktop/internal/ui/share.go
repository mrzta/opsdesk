package ui

import (
	"cmp"
	"maps"
	"slices"

	"wintray/internal/core"
	"wintray/internal/vpn/wire"
)

// shareStep is what is still to be told so that server and service agree about the network that this PC shares. The service
// knows what the person wants, and the server what the admin allows.
type shareStep struct {
	Offer bool // tell the server: this network with this key, or none any more
	Net   string
	Key   string
	Link  *wire.ShareLink // tell the service: the server's answer; empty: not allowed
}

func nextShareStep(lan *core.LAN, vpn *wire.Status) (s shareStep) {
	if lan == nil || vpn == nil || vpn.Phase != "active" { // a server from before this, or none
		return s
	}
	if vpn.Share == nil {
		s.Offer = lan.State != "" && lan.State != "off"
		return s
	}
	if lan.Net != vpn.Share.Net || lan.Key != vpn.Share.Key {
		s.Offer, s.Net, s.Key = true, vpn.Share.Net, vpn.Share.Key
		return s
	}
	now, was := lan.Link(), wire.ShareLink{}
	if lan.State == "on" && now == was { // the server could not say now where
		return s
	}
	if vpn.Share.Link != nil {
		was = *vpn.Share.Link
	}
	if now != was {
		s.Link = &now
	}
	return s
}

// newNames are the names that the service does not have yet, and whether there are other ones than it has.
func newNames(s *core.Status, live bool, vpn *wire.Status) (names map[string]string, ending string, other bool) {
	if !live || s == nil || s.Me.Names == nil || vpn == nil || vpn.Phase != "active" {
		return nil, "", false
	}
	names, ending = map[string]string{}, namesEnd(s)
	for _, n := range s.Me.Names {
		if n.Name != "" && wire.GoodNames(map[string]string{n.Name: n.Address}, ending) == nil { // one that is wrong does not cost the others
			names[n.Name] = n.Address
		}
	}
	if len(names) > 0 && vpn.NamesAsk == ending {
		return names, ending, false // the person has not said yes yet
	}
	return names, ending, !maps.Equal(names, vpn.Names)
}

// namesEnd is what the names end in. A server of version 4.8.0 had one ending and did not say it.
func namesEnd(s *core.Status) string { return cmp.Or(s.Me.Ending, "internal") }

// newNetworks are those behind the server that changed since this PC connected to its exit node; nil: none did.
func newNetworks(s *core.Status, live bool, vpn *wire.Status) []string {
	if !live || s == nil || vpn == nil || !vpn.Connected || vpn.Exit == "" || vpn.Exit != s.Me.DirectExit || len(s.Me.Networks) == 0 ||
		slices.Equal(s.Me.Networks, vpn.Networks) {
		return nil
	}
	return s.Me.Networks
}
