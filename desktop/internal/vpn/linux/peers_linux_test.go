package linux

import (
	"net/netip"
	"testing"

	"github.com/google/nftables/expr"

	"wintray/internal/vpn/mesh"
)

// A device that reaches this PC without the server gets no further than its address in the VPN. Somebody has to say no at the end.
func TestNothingButThisPC(t *testing.T) {
	lines := onlyHere([]string{"10.8.0.2/24", "fd00::2/64", "nonsense"})
	if len(lines) != 3 {
		t.Fatalf("%d lines", len(lines))
	}
	for i, want := range []string{"10.8.0.2", "fd00::2", ""} {
		line := lines[i]
		verdict, _ := line[len(line)-1].(*expr.Verdict)
		at, _ := line[len(line)-2].(*expr.Cmp)
		if want == "" {
			if verdict == nil || verdict.Kind != expr.VerdictDrop || len(line) != 3 {
				t.Errorf("the last line: %+v", line)
			}
			continue
		}
		if got, _ := netip.AddrFromSlice(at.Data); verdict == nil || verdict.Kind != expr.VerdictAccept || got.String() != want {
			t.Errorf("line %d: %v %+v", i, got, verdict)
		}
	}
}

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
	if p := peerConfig(mesh.Change{Endpoint: at}); !p.UpdateOnly || p.ReplaceAllowedIPs || p.Endpoint == nil {
		t.Errorf("another place: %+v", p)
	}
	if p := peerConfig(mesh.Change{Remove: true}); !p.Remove || p.UpdateOnly {
		t.Errorf("gone: %+v", p)
	}
	if w := word(mesh.Key{1}); len(w) != 2 || !w[0].UpdateOnly || !w[1].UpdateOnly || *w[0].PersistentKeepaliveInterval != 0 || *w[1].PersistentKeepaliveInterval != mesh.Alive ||
		w[0].ReplaceAllowedIPs || w[1].ReplaceAllowedIPs || w[1].PublicKey != w[0].PublicKey {
		t.Errorf("a word: %+v", w)
	}
}
