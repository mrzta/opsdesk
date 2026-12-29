package core

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mrzta/opsdesk/internal/config"
)

// shareHelper is the root helper as far as a shared network goes.
type shareHelper struct {
	links map[string]map[string]any
	calls int
	fails bool
}

func (h *shareHelper) Call(_ context.Context, argv []string, _ []byte) ([]byte, error) {
	switch argv[0] {
	case "net-status":
		return []byte(`{"wg_subnet":"10.8.0.0/24"}`), nil
	case "snapshot":
		return []byte(`{"clients":[{"name":"pc","ip":"10.8.0.2","pubkey":"K"},{"name":"phone","ip":"10.8.0.3"},{"name":"guest","ip":"10.8.0.4"}]}`), nil
	case "link-set":
		if h.fails {
			return nil, errors.New("the firewall is busy")
		}
		var given map[string]any
		_ = json.Unmarshal([]byte(argv[2]), &given)
		h.calls++
		if delete(h.links, argv[1]); len(given["lans"].([]any)) > 0 {
			h.links[argv[1]] = given
		}
	}
	nodes := []any{}
	for name, l := range h.links {
		nodes = append(nodes, map[string]any{"name": name, "exit": l["exit"] == true, "lans": l["lans"], "public_key": "S", "endpoint": "10.8.0.1:51901", "address": "198.18.240.6"})
	}
	return json.Marshal(map[string]any{"nodes": nodes})
}

// A PC only asks. Nothing is reachable before the admin says so, then only for the same person's devices, and a new network is a
// new question.
func TestSharingANetwork(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	h := &shareHelper{links: map[string]map[string]any{}}
	op := NewOpContext(config.Config{State: dir, ActionLog: filepath.Join(dir, "actions.log")}, h)
	for device, person := range map[string]string{"pc": "anna", "phone": "anna", "guest": "bob"} {
		if err := op.Meta.Set(device, func(e map[string]any) { e["person"] = person }); err != nil {
			t.Fatal(err)
		}
	}
	pc := op
	pc.AppToken, pc.CallerIP = DeviceToken("pc"), "10.8.0.2"
	const lan = "192.168.1.0/24"
	key := strings.Repeat("A", 43) + "="
	now := ""
	offer := func(network, key, state string) map[string]any {
		t.Helper()
		now = network
		got, err := OfferLAN(ctx, pc, network, key)
		if err != nil || got["state"] != state {
			t.Fatalf("%s: %v %v, not %s", network, got, err, state)
		}
		return got
	}
	answer := func(on, all bool) {
		t.Helper()
		if _, err := shareLAN(ctx, op, shareInput{Name: "pc", Net: now, On: on, All: all}); err != nil {
			t.Fatal(err)
		}
	}
	who := func() any { return h.links["pc"]["for"] }

	if _, err := shareLAN(ctx, op, shareInput{Name: "pc", On: true}); err == nil {
		t.Error("allowed what nobody offers")
	}
	offer(lan, key, "asked")
	if h.calls != 0 {
		t.Error("something changed before the admin said yes")
	}
	answer(true, false)
	if got, _ := who().([]any); len(got) != 1 || got[0] != "phone" {
		t.Errorf("for whom: %v", who())
	}
	if got := pc.sharing(ctx, "pc"); got["state"] != "on" || got["public_key"] != "S" || got["endpoint"] != "10.8.0.1:51901" || got["address"] == nil || got["key"] != key {
		t.Errorf("the PC is told: %v", got)
	}
	calls := h.calls
	if offer(lan, key, "on"); h.calls != calls {
		t.Error("asked again, everything is made again")
	}
	other := strings.Repeat("B", 42) + "A="
	if offer(lan, other, "asked"); len(h.links) > 0 { // the app was installed again: maybe at another place
		t.Errorf("%v", h.links)
	}
	answer(true, false)
	if h.links["pc"]["pub"] != other {
		t.Errorf("%v", h.links)
	}
	answer(true, true)
	if who() != nil {
		t.Errorf("everybody: %v", who())
	}
	if offer("192.168.2.0/24", other, "asked"); len(h.links) > 0 {
		t.Error("another network, and the old answer counts for it")
	}
	answer(false, false)
	offer("192.168.2.0/24", other, "refused")
	answer(true, false)
	offer("", "", "off")
	if len(h.links) > 0 {
		t.Error("ended, and still there")
	}

	for _, bad := range []string{"192.168.1.5/24", "8.8.8.0/24", "10.8.0.0/24", "10.0.0.0/8", "0.0.0.0/0", "fd00::/64", "x"} {
		if got, err := OfferLAN(ctx, pc, bad, key); err == nil {
			t.Errorf("%s: %v", bad, got)
		}
	}
	if _, err := OfferLAN(ctx, pc, lan, "short"); err == nil {
		t.Error("a key that is none")
	}
	elsewhere := pc
	elsewhere.CallerIP = "10.8.0.4"
	if _, err := OfferLAN(ctx, elsewhere, lan, key); err == nil {
		t.Error("another device speaks for this one")
	}
	// Not what the admin was not shown, not what another PC has already, and not beside being an exit node.
	offer(lan, key, "asked")
	refused := func(net, code string) {
		t.Helper()
		if _, err := shareLAN(ctx, op, shareInput{Name: "pc", Net: net, On: true}); err == nil || err.(*OpError).Code != code || pc.sharing(ctx, "pc")["state"] != "asked" {
			t.Errorf("%s: %v", code, err)
		}
	}
	refused("192.168.2.0/24", "changed")
	h.links["guest"] = map[string]any{"lans": []any{"192.168.0.0/16"}}
	refused(lan, "same_network")
	delete(h.links, "guest")
	h.links["pc"] = map[string]any{"lans": []any{}, "exit": true}
	refused(lan, "is_exit")
	calls = h.calls
	if answer(false, false); h.calls != calls {
		t.Error("a no ends the exit node")
	}
	delete(h.links, "pc")
	offer("", "", "off")
	// What fails is not kept as done.
	offer(lan, key, "asked")
	h.fails = true
	if _, err := shareLAN(ctx, op, shareInput{Name: "pc", Net: lan, On: true}); err == nil || pc.sharing(ctx, "pc")["state"] != "asked" {
		t.Error("the firewall refused, and it counts as shared")
	}
	if names, err := op.mates(ctx, "guest"); err != nil || !slices.Equal(names, []string{}) {
		t.Error(names, err)
	}
}
