package linux

import (
	"net/netip"
	"testing"

	"wintray/internal/vpn/mesh"
)

// What is decided about a device is what WireGuard is told: a new one carries nothing, and a known one is never made again.
func TestAChangeAsWireGuardTakesIt(t *testing.T) {
	at := netip.MustParseAddrPort("198.51.101.9:51820")
	if p := peerConfig(mesh.Change{Add: true, Endpoint: at}); p.UpdateOnly || p.Remove || !p.ReplaceAllowedIPs || len(p.AllowedIPs) != 0 ||
		p.PersistentKeepaliveInterval == nil || p.Endpoint.String() != at.String() {
		t.Errorf("new: %+v", p)
	}
	if p := peerConfig(mesh.Change{Route: netip.MustParseAddr("10.8.0.3")}); !p.UpdateOnly || !p.ReplaceAllowedIPs || len(p.AllowedIPs) != 1 ||
		p.AllowedIPs[0].String() != "10.8.0.3/32" || p.Endpoint != nil || p.PersistentKeepaliveInterval != nil {
		t.Errorf("it answers: %+v", p)
	}
	if p := peerConfig(mesh.Change{Unroute: true}); !p.UpdateOnly || !p.ReplaceAllowedIPs || len(p.AllowedIPs) != 0 {
		t.Errorf("it is quiet: %+v", p)
	}
	if p := peerConfig(mesh.Change{Endpoint: at}); !p.UpdateOnly || p.ReplaceAllowedIPs || p.Endpoint == nil {
		t.Errorf("another place: %+v", p)
	}
	if p := peerConfig(mesh.Change{Remove: true}); !p.Remove || p.UpdateOnly {
		t.Errorf("gone: %+v", p)
	}
}
