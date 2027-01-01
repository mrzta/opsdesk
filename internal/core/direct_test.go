package core

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
)

type directHelper struct {
	namesHelper
	snapshot string
}

func (h *directHelper) Call(ctx context.Context, argv []string, body []byte) ([]byte, error) {
	if argv[0] == "snapshot" {
		return []byte(h.snapshot), nil
	}
	return h.namesHelper.Call(ctx, argv, body)
}

// Two devices are told of each other only when both want it, both may reach the other, and both are there.
func TestDevicesAreToldOfEachOther(t *testing.T) {
	ctx, dir, now := context.Background(), t.TempDir(), time.Now().Unix()
	h := &directHelper{namesHelper: namesHelper{own: map[string]string{}}}
	h.snapshot = fmt.Sprintf(`{"clients":[{"name":"pc","ip":"10.8.0.2","enabled":true,"pubkey":"A"},{"name":"nas","ip":"10.8.0.3","enabled":true,"pubkey":"B"},`+
		`{"name":"guest","ip":"10.8.0.4","enabled":true,"pubkey":"C"},{"name":"old","ip":"10.8.0.5","enabled":true,"pubkey":"D"},{"name":"near","ip":"10.8.0.6","enabled":true,"pubkey":"E"}],`+
		`"peers":[{"pubkey":"A","endpoint":"203.0.114.7:40000","handshake":%d},{"pubkey":"B","endpoint":"198.51.101.9:51820","handshake":%d},`+
		`{"pubkey":"C","endpoint":"198.51.101.10:1","handshake":%d},{"pubkey":"D","endpoint":"198.51.101.11:1","handshake":%d},{"pubkey":"E","endpoint":"192.168.1.9:1","handshake":%d}]}`,
		now, now, now, now-3600, now)
	op := NewOpContext(config.Config{State: dir, ActionLog: filepath.Join(dir, "actions.log")}, h)
	for device, person := range map[string]string{"pc": "anna", "nas": "anna", "old": "anna", "near": "anna", "guest": "bob"} {
		if err := op.Meta.Set(device, func(m map[string]any) { m["person"] = person }); err != nil {
			t.Fatal(err)
		}
	}
	as := func(device, ip string) OpContext {
		o := op
		o.AppToken, o.CallerIP = DeviceToken(device), ip
		return o
	}
	if peers, wants := op.peersFor(ctx, "pc"); wants || len(peers) != 0 {
		t.Fatalf("nobody asked: %v", peers)
	}
	if _, err := WantDirect(ctx, as("pc", "10.8.0.9"), true, ""); err == nil {
		t.Error("another device speaks for this one")
	}
	if _, err := WantDirect(ctx, as("pc", "10.8.0.2"), true, ""); err != nil {
		t.Fatal(err)
	}
	if peers, wants := op.peersFor(ctx, "pc"); !wants || len(peers) != 0 {
		t.Fatalf("only one of the two wants it: %v", peers)
	}
	for device, ip := range map[string]string{"nas": "10.8.0.3", "guest": "10.8.0.4", "old": "10.8.0.5", "near": "10.8.0.6"} {
		if _, err := WantDirect(ctx, as(device, ip), true, ""); err != nil {
			t.Fatal(err)
		}
	}
	// Not the guest, who is another person's; not the one that was last heard an hour ago; not the one behind the server's own router.
	peers, _ := op.peersFor(ctx, "pc")
	if len(peers) != 1 || peers[0]["address"] != "10.8.0.3" || peers[0]["public_key"] != "B" || peers[0]["endpoint"] != "198.51.101.9:51820" {
		t.Fatalf("%v", peers)
	}
	if back, _ := op.peersFor(ctx, "nas"); len(back) != 1 || back[0]["public_key"] != "A" {
		t.Errorf("the other way: %v", back)
	}
	if _, err := WantDirect(ctx, as("nas", "10.8.0.3"), false, ""); err != nil {
		t.Fatal(err)
	}
	if peers, _ := op.peersFor(ctx, "pc"); len(peers) != 0 {
		t.Errorf("it wants no more of it: %v", peers)
	}
}

// An app says yes by itself while nobody said anything, so the server tells it that, and a no stays a no. Where a device is on its own
// network hears only one behind the same router.
func TestDevicesBehindTheSameRouter(t *testing.T) {
	ctx, dir, now := context.Background(), t.TempDir(), time.Now().Unix()
	h := &directHelper{namesHelper: namesHelper{own: map[string]string{}}}
	h.snapshot = fmt.Sprintf(`{"clients":[{"name":"pc","ip":"10.8.0.2","enabled":true,"pubkey":"A"},{"name":"nas","ip":"10.8.0.3","enabled":true,"pubkey":"B"},`+
		`{"name":"far","ip":"10.8.0.4","enabled":true,"pubkey":"C"}],"peers":[{"pubkey":"A","endpoint":"198.51.101.9:40000","handshake":%d},`+
		`{"pubkey":"B","endpoint":"198.51.101.9:51820","handshake":%d},{"pubkey":"C","endpoint":"198.51.101.10:1","handshake":%d}]}`, now, now, now)
	op := NewOpContext(config.Config{State: dir, ActionLog: filepath.Join(dir, "actions.log")}, h)
	for device, ip := range map[string]string{"pc": "10.8.0.2", "nas": "10.8.0.3", "far": "10.8.0.4"} {
		if err := op.Meta.Set(device, func(m map[string]any) { m["person"] = "anna" }); err != nil {
			t.Fatal(err)
		}
		o := op
		o.AppToken, o.CallerIP = DeviceToken(device), ip
		if _, err := WantDirect(ctx, o, true, "192.168.1."+ip[len(ip)-1:]+":40000"); err != nil {
			t.Fatal(err)
		}
	}
	locals := func(device string) map[any]any {
		out := map[any]any{}
		peers, _ := op.peersFor(ctx, device)
		for _, p := range peers {
			out[p["address"]] = p["local"]
		}
		return out
	}
	if got := locals("pc"); len(got) != 2 || got["10.8.0.3"] != "192.168.1.3:40000" || got["10.8.0.4"] != nil {
		t.Errorf("%v", got)
	}
	if got := locals("far"); len(got) != 2 || got["10.8.0.2"] != nil || got["10.8.0.3"] != nil {
		t.Errorf("a device somewhere else hears where they are at home: %v", got)
	}
	nas := op
	nas.AppToken, nas.CallerIP = DeviceToken("nas"), "10.8.0.3"
	if _, err := WantDirect(ctx, nas, true, "8.8.8.8:53"); err != nil {
		t.Fatal(err)
	}
	if got := locals("pc"); got["10.8.0.3"] != nil {
		t.Errorf("an address that is not at home is passed on: %v", got)
	}
	if _, err := WantDirect(ctx, nas, false, ""); err != nil {
		t.Fatal(err)
	}
	if on, said := op.Meta.Load()["nas"]["peer_to_peer"].(bool); on || !said {
		t.Error("a no is forgotten, and the app would say yes again")
	}
	for _, c := range []struct {
		a, b string
		same bool
	}{{"2001:db8:1:2::1", "2001:db8:1:2:5::9", true}, {"2001:db8:1:2::1", "2001:db8:1:3::1", false}, {"198.51.101.9", "2001:db8::1", false}} {
		if got := sameRouter(netip.MustParseAddr(c.a), netip.MustParseAddr(c.b)); got != c.same {
			t.Errorf("%s %s: %v", c.a, c.b, got)
		}
	}
	if sameRouter(netip.Addr{}, netip.Addr{}) {
		t.Error("two that are nowhere are at the same place")
	}
}
