package linux

import (
	"net"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"wintray/internal/vpn/wire"
)

// Nothing goes to another device directly before it answered there, and nothing any more once it is quiet.
func TestOtherDevicesWithoutTheServer(t *testing.T) {
	a, _ := wgtypes.GeneratePrivateKey()
	server, _ := wgtypes.GeneratePrivateKey()
	nas := wire.Peer{Address: "10.8.0.3", PublicKey: a.PublicKey().String(), Endpoint: "198.51.101.9:51820"}
	ours, seen, now := map[wgtypes.Key]bool{}, map[wgtypes.Key]heard{}, time.Now()
	at := &net.UDPAddr{IP: net.ParseIP("198.51.101.9").To4(), Port: 51820}
	theServer := wgtypes.Peer{PublicKey: server.PublicKey(), AllowedIPs: []net.IPNet{{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}}}

	// New: it is added, and carries nothing.
	change, direct := peerPlan([]wire.Peer{nas}, []wgtypes.Peer{theServer}, ours, seen, now)
	if len(change) != 1 || len(direct) != 0 || change[0].PublicKey != a.PublicKey() || len(change[0].AllowedIPs) != 0 || !change[0].ReplaceAllowedIPs ||
		change[0].Endpoint.String() != at.String() || change[0].PersistentKeepaliveInterval == nil || change[0].UpdateOnly {
		t.Fatalf("%+v %v", change, direct)
	}
	// It does not answer: nothing changes, however long.
	quiet := wgtypes.Peer{PublicKey: a.PublicKey(), Endpoint: at}
	for i := range 5 {
		if change, direct = peerPlan([]wire.Peer{nas}, []wgtypes.Peer{theServer, quiet}, ours, seen, now.Add(time.Duration(i)*time.Minute)); len(change)+len(direct) != 0 {
			t.Fatalf("without an answer: %+v %v", change, direct)
		}
	}
	// It answers: its address goes there, and only that one.
	now = now.Add(10 * time.Minute)
	live := wgtypes.Peer{PublicKey: a.PublicKey(), Endpoint: at, LastHandshakeTime: now, ReceiveBytes: 92}
	change, direct = peerPlan([]wire.Peer{nas}, []wgtypes.Peer{theServer, live}, ours, seen, now)
	if len(change) != 1 || !change[0].UpdateOnly || len(change[0].AllowedIPs) != 1 || change[0].AllowedIPs[0].String() != "10.8.0.3/32" || len(direct) != 1 || direct[0] != "10.8.0.3" {
		t.Fatalf("%+v %v", change, direct)
	}
	live.AllowedIPs = change[0].AllowedIPs
	// It keeps saying something: nothing to do.
	for i := range 6 {
		live.ReceiveBytes += 32
		if change, direct = peerPlan([]wire.Peer{nas}, []wgtypes.Peer{theServer, live}, ours, seen, now.Add(time.Duration(i)*20*time.Second)); len(change) != 0 || len(direct) != 1 {
			t.Fatalf("while it answers: %+v %v", change, direct)
		}
	}
	now = now.Add(100 * time.Second)
	// Quiet for too long, and at another address by now: back through the server, and tried at the new place.
	moved := nas
	moved.Endpoint = "198.51.101.9:40001"
	change, direct = peerPlan([]wire.Peer{moved}, []wgtypes.Peer{theServer, live}, ours, seen, now.Add(peerQuiet+time.Second))
	if len(change) != 1 || !change[0].ReplaceAllowedIPs || len(change[0].AllowedIPs) != 0 || len(direct) != 0 || change[0].Endpoint.Port != 40001 {
		t.Fatalf("quiet: %+v %v", change, direct)
	}
	// While it answers its address is its own business: WireGuard follows it.
	live.ReceiveBytes += 32
	if change, _ = peerPlan([]wire.Peer{moved}, []wgtypes.Peer{theServer, live}, ours, seen, now.Add(peerQuiet+2*time.Second)); len(change) != 0 {
		t.Errorf("it answers, and its address is changed: %+v", change)
	}
	// Not wanted any more: it goes, and the server stays.
	change, direct = peerPlan(nil, []wgtypes.Peer{theServer, live}, ours, seen, now)
	if len(change) != 1 || !change[0].Remove || change[0].PublicKey != a.PublicKey() || len(direct) != 0 || len(ours) != 0 {
		t.Fatalf("%+v %v", change, direct)
	}
	if change, _ = peerPlan(nil, []wgtypes.Peer{theServer}, ours, seen, now); len(change) != 0 {
		t.Errorf("the server is touched: %+v", change)
	}
}
