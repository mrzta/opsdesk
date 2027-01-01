package win

import (
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/windows/driver"

	"wintray/internal/vpn/mesh"
)

// What is decided about a device is what the driver is told: a new one carries nothing, and a known one is never made again.
func TestAChangeAsTheDriverTakesIt(t *testing.T) {
	at := netip.MustParseAddrPort("198.51.101.9:51820")
	has := func(p *driver.Peer, want driver.PeerFlag) bool {
		return p != nil && p.Flags == want|driver.PeerHasPublicKey
	}
	if p, a, err := peerChange(mesh.Change{Add: true, Endpoint: at}); err != nil || a != nil || p.PersistentKeepalive != 25 || p.Endpoint.AddrPort() != at ||
		!has(p, driver.PeerHasPersistentKeepalive|driver.PeerReplaceAllowedIPs|driver.PeerHasEndpoint) {
		t.Errorf("new: %+v %+v %v", p, a, err)
	}
	p, a, err := peerChange(mesh.Change{Route: netip.MustParseAddr("10.8.0.3")})
	if err != nil || a == nil || a.Cidr != 32 || a.Address[0] != 10 || a.Address[3] != 3 || p.AllowedIPsCount != 1 || !has(p, driver.PeerUpdateOnly|driver.PeerReplaceAllowedIPs) {
		t.Errorf("it answers: %+v %+v %v", p, a, err)
	}
	if p, a, _ := peerChange(mesh.Change{Unroute: true}); a != nil || !has(p, driver.PeerUpdateOnly|driver.PeerReplaceAllowedIPs) {
		t.Errorf("it is quiet: %+v", p)
	}
	if p, _, _ := peerChange(mesh.Change{Endpoint: at}); !has(p, driver.PeerUpdateOnly|driver.PeerHasEndpoint) {
		t.Errorf("another place: %+v", p)
	}
	if p, _, _ := peerChange(mesh.Change{Remove: true}); !has(p, driver.PeerRemove) {
		t.Errorf("gone: %+v", p)
	}
}
