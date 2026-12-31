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
		if delete(h.links, argv[1]); len(given["lans"].([]any)) > 0 || given["exit"] == true {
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
		got, err := OfferLAN(ctx, pc, network, key, false)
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
		if got, err := OfferLAN(ctx, pc, bad, key, false); err == nil {
			t.Errorf("%s: %v", bad, got)
		}
	}
	if _, err := OfferLAN(ctx, pc, lan, "short", false); err == nil {
		t.Error("a key that is none")
	}
	elsewhere := pc
	elsewhere.CallerIP = "10.8.0.4"
	if _, err := OfferLAN(ctx, elsewhere, lan, key, false); err == nil {
		t.Error("another device speaks for this one")
	}
	// Not what the admin was not shown, and not what another PC has already.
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
	// Another PC of the same place shares it already: this one takes its place when the admin says so.
	phone := op
	phone.AppToken, phone.CallerIP = DeviceToken("phone"), "10.8.0.3"
	if _, err := OfferLAN(ctx, phone, lan, key, false); err != nil {
		t.Fatal(err)
	}
	if _, err := shareLAN(ctx, op, shareInput{Name: "phone", Net: lan, On: true}); err != nil {
		t.Fatal(err)
	}
	refused(lan, "same_network")
	// Both, when the admin says that they are in the same place; never a network that only overlaps.
	if _, err := shareLAN(ctx, op, shareInput{Name: "pc", Net: lan, On: true, Both: true}); err != nil || h.links["phone"] == nil || h.links["pc"] == nil {
		t.Fatalf("both: %v %v", err, h.links)
	}
	if _, err := shareLAN(ctx, op, shareInput{Name: "pc", Net: lan, On: false}); err != nil {
		t.Fatal(err)
	}
	if _, err := OfferLAN(ctx, pc, "", "", false); err != nil {
		t.Fatal(err)
	}
	offer(lan, key, "asked")
	h.links["guest"] = map[string]any{"lans": []any{"192.168.0.0/16"}}
	if _, err := shareLAN(ctx, op, shareInput{Name: "pc", Net: lan, On: true, Both: true}); err == nil || err.(*OpError).Code != "same_network" {
		t.Errorf("a network that overlaps another one: %v", err)
	}
	delete(h.links, "guest")
	if _, err := shareLAN(ctx, op, shareInput{Name: "pc", Net: lan, On: true, Instead: true}); err != nil || h.links["phone"] != nil || h.links["pc"] == nil ||
		phone.sharing(ctx, "phone")["state"] != "refused" {
		t.Fatalf("%v %v", err, h.links)
	}
	if _, err := OfferLAN(ctx, phone, "", "", false); err != nil {
		t.Fatal(err)
	}
	offer("", "", "off")
	// A PC that offers to be an exit node: a question of its own, beside the network or without one.
	exit := func(network string) map[string]any {
		t.Helper()
		got, err := OfferLAN(ctx, pc, network, key, true)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := exit(""); got["exit"] != "asked" || got["state"] != "off" || len(h.links) > 0 {
		t.Fatalf("%v %v", got, h.links)
	}
	if _, err := shareLAN(ctx, op, shareInput{Name: "pc", On: true}); err == nil || err.(*OpError).Code != "nothing_offered" {
		t.Errorf("a network that nobody offered: %v", err)
	}
	if _, err := exitNode(ctx, op, exitNodeInput{Name: "guest", On: true}); err == nil || err.(*OpError).Code != "nothing_offered" {
		t.Errorf("an exit node that nobody offered: %v", err)
	}
	if _, err := exitNode(ctx, op, exitNodeInput{Name: "pc", On: true}); err != nil || h.links["pc"]["exit"] != true || len(h.links["pc"]["lans"].([]any)) != 0 {
		t.Fatalf("%v %v", err, h.links)
	}
	if got := exit(""); got["exit"] != "on" || got["public_key"] != "S" {
		t.Errorf("the PC is not told: %v", got)
	}
	// The network beside it is asked, and the exit node goes on; then both are on.
	if got := exit(lan); got["exit"] != "on" || got["state"] != "asked" || h.links["pc"]["exit"] != true {
		t.Fatalf("%v %v", got, h.links)
	}
	now = lan
	if answer(true, true); h.links["pc"]["exit"] != true || len(h.links["pc"]["lans"].([]any)) != 1 {
		t.Fatalf("%v", h.links)
	}
	// The app of before this, or the PC, says no more of the exit node: only the network stays.
	if offer(lan, key, "on"); h.links["pc"]["exit"] != false || len(h.links["pc"]["lans"].([]any)) != 1 {
		t.Fatalf("%v", h.links)
	}
	if got := exit(lan); got["exit"] != "asked" || got["state"] != "on" {
		t.Errorf("an exit node again without a question: %v", got)
	}
	if _, err := exitNode(ctx, op, exitNodeInput{Name: "pc"}); err != nil || exit(lan)["exit"] != "refused" {
		t.Errorf("%v", err)
	}
	offer("", "", "off")
	if len(h.links) > 0 {
		t.Error("ended, and still there")
	}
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
