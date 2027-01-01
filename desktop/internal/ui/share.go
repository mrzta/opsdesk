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
	Exit  bool            // and this PC as an exit node
	Link  *wire.ShareLink // tell the service: the server's answer; empty: not allowed
}

func nextShareStep(lan *core.LAN, vpn *wire.Status) (s shareStep) {
	if lan == nil || vpn == nil || vpn.Phase != "active" { // a server from before this, or none
		return s
	}
	if vpn.Share == nil {
		s.Offer = lan.State != "" && lan.State != "off" || lan.Exit != ""
		return s
	}
	if lan.Net != vpn.Share.Net || lan.Key != vpn.Share.Key || (lan.Exit != "") != vpn.Share.Exit {
		s.Offer, s.Net, s.Key, s.Exit = true, vpn.Share.Net, vpn.Share.Key, vpn.Share.Exit
		return s
	}
	now, was := lan.Link(), wire.ShareLink{}
	if (lan.State == "on" || lan.Exit == "on") && now == was { // the server could not say now where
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
	if !live || s == nil || vpn == nil || vpn.Phase != "active" {
		return nil, "", false
	}
	if s.Me.Names == nil { // no names from this server: only its addresses can be new
		return vpn.Names, namesEnd(s), newWays(s, vpn) != nil
	}
	names, ending = map[string]string{}, namesEnd(s)
	for _, n := range s.Me.Names {
		if n.Name != "" && wire.GoodNames(map[string]string{n.Name: n.Address}, ending) == nil { // one that is wrong does not cost the others
			names[n.Name] = n.Address
		}
	}
	return names, ending, !maps.Equal(names, vpn.Names) || newWays(s, vpn) != nil
}

// newWays are the server's own addresses, when the service has other ones; nil: nothing to tell. A server that gives none, or one
// that this app does not know, changes nothing.
func newWays(s *core.Status, vpn *wire.Status) []string {
	if len(s.Me.Ways) == 0 || wire.GoodWays(s.Me.Ways) != nil || slices.Equal(s.Me.Ways, vpn.Ways) {
		return nil
	}
	return s.Me.Ways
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

// shareLeft is what the server is told when the network is no longer shared: nothing, or that this PC is an exit node still.
func shareLeft(settings core.Settings, st *wire.Status) (core.Settings, string, string, bool) {
	if st != nil && st.Share != nil {
		return settings, st.Share.Net, st.Share.Key, st.Share.Exit
	}
	return settings, "", "", false
}

// peersStep is what there is to do for reaching the other devices without the server in between.
type peersStep struct {
	Say  bool // tell the server whether this PC wants it, and where it is on its own network
	On   bool // what is said
	Tell bool // bring the devices that the server named to the service
}

// nextPeersStep switches it on by itself: nobody has to know that it exists. Only who said no keeps it off: this PC's own service
// remembers that, and the server hears it. While the server does not answer nothing is said, and the service forgets the devices after
// some minutes: it cannot hear then that one was removed.
func nextPeersStep(s *core.Status, live bool, vpn *wire.Status) (step peersStep) {
	if !live || s == nil || vpn == nil || vpn.Phase != "active" || !vpn.Reaches {
		return step
	}
	if vpn.DirectOff {
		return peersStep{Say: s.Me.PeerToPeer}
	}
	step.Tell = vpn.PeersOld || !slices.Equal(wire.GoodPeers(s.Me.Peers), vpn.Peers)
	if said := s.Me.PeerToPeerSaid; said != nil {
		step.Say = !*said || s.Me.PeerToPeer && vpn.Local != "" && vpn.Local != s.Me.PeerLocal
		step.On = step.Say
	}
	return step
}

// saidPeers is the server's status after this PC said that, until the server says it itself.
func saidPeers(s *core.Status, on bool, local string) *core.Status {
	now, yes := *s, true
	now.Me.PeerToPeer, now.Me.PeerToPeerSaid, now.Me.PeerLocal = on, &yes, local
	if !on {
		now.Me.Peers = nil
	}
	return &now
}
