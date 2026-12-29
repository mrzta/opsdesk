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
	"github.com/mrzta/opsdesk/internal/pia"
	"github.com/mrzta/opsdesk/internal/secretbox"
)

// exitHelper is the root helper as far as the exits go: who goes where, and who goes there by itself.
type exitHelper struct {
	exits  map[string]any
	direct map[string]bool
	calls  []string
	fails  string // the command that is refused
}

func (h *exitHelper) Call(_ context.Context, argv []string, _ []byte) ([]byte, error) {
	line := strings.Join(argv, " ")
	switch argv[0] {
	case "exit-set", "exit-direct":
		if h.calls = append(h.calls, line); argv[0] == h.fails {
			return nil, errors.New("the firewall is busy")
		}
		if argv[1] == "old" {
			return nil, errors.New("no such client")
		}
		delete(h.exits, argv[1])
		if h.direct[argv[1]] = argv[0] == "exit-direct"; len(argv) > 2 {
			h.exits[argv[1]] = argv[2]
		}
	case "net-status":
		return []byte(`{"wg_subnet":"10.8.0.0/24"}`), nil
	case "snapshot":
		return []byte(`{"clients":[{"name":"phone","ip":"10.8.0.2","pubkey":"K"}]}`), nil
	}
	dns := map[string]any{}
	for device, on := range h.direct {
		if on {
			dns[device] = map[string]any{"state": "direct", "servers": []string{}}
		}
	}
	nodes := []any{map[string]any{"name": "PIA", "provider": "pia", "place": "Belgium", "exit": true, "lost": 0}, map[string]any{"name": "office", "provider": "file", "exit": true, "lost": 0},
		map[string]any{"name": "nas", "lans": []string{"192.168.7.0/24"}}, map[string]any{"name": "pc", "lans": []string{"192.168.9.0/24"}, "for": []string{"tv"}},
		map[string]any{"name": "phone", "lans": []string{"192.168.11.0/24"}}} // not for the phone, and its own
	return json.Marshal(map[string]any{"nodes": nodes, "exits": h.exits, "dns": dns, "lans": []any{map[string]any{"net": "192.168.7.0/24"}}})
}

// A device that connects to its exit by itself is locked out here before it gets its connection, and that is where
// the lists say so.
func TestADirectExitLocksFirst(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	h := &exitHelper{exits: map[string]any{}, direct: map[string]bool{}}
	p := NewProviders(filepath.Join(dir, "vpn-providers.json"), dir)
	sealed, err := secretbox.Seal("word", piaPurpose, dir)
	if err != nil {
		t.Fatal(err)
	}
	links := map[string]*savedLink{"PIA": {Kind: "pia", Place: "be"}, "office": {Kind: "file"}}
	// As older versions left it: three devices, of which one is gone, and an exit that is gone.
	before := map[string]string{"tv": "PIA", "old": "PIA", "nas": "away"}
	if err := p.save(providerData{Links: links, PIA: &savedAccount{"p1", sealed}, Direct: before}); err != nil {
		t.Fatal(err)
	}
	var refused error
	p.Connect = func(context.Context, string, string, string, string) (pia.Link, error) {
		if h.direct["phone"] {
			t.Error("locked before there is another way")
		}
		return pia.Link{Pub: "P", Endpoint: "192.0.2.1:1337", Address: "10.20.30.41", Ask: "10.0.0.243"}, refused
	}
	op := NewOpContext(config.Config{State: dir, ActionLog: filepath.Join(dir, "actions.log")}, h)
	op.Providers, op.AppToken, op.CallerIP = p, DeviceToken("phone"), "10.8.0.2"
	const key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

	if got, err := DirectExit(ctx, op, "office", key, false); got != nil || err != nil || len(h.calls) > 0 {
		t.Fatal("a file has one key, for this server alone:", got, err, h.calls)
	}
	refused = errors.New("no answer")
	if got, err := DirectExit(ctx, op, "PIA", key, false); got != nil || err == nil || len(h.calls) > 0 {
		t.Fatal("locked although the provider said no:", got, err, h.calls)
	}
	refused, h.fails = nil, "exit-direct"
	if got, err := DirectExit(ctx, op, "PIA", key, false); got != nil || err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatal("it got its connection without the lock:", got, err)
	}
	h.fails, h.calls = "", nil
	got, err := DirectExit(ctx, op, "PIA", key, false)
	if err != nil || got["address"] != "10.20.30.41" || !slices.Equal(got["networks"].([]string), []string{"10.8.0.0/24", "192.168.6.0/23"}) ||
		!slices.Equal(h.calls, []string{"exit-direct phone PIA"}) {
		t.Fatal(got, err, h.calls)
	}
	h.calls = nil
	delete(h.direct, "phone")
	if _, err := DirectExit(ctx, op, "PIA", key, true); err != nil || !slices.Equal(h.calls, []string{"exit-direct phone PIA 10.20.30.41"}) { // with one tunnel
		t.Fatal(err, h.calls)
	}
	list, err := linksList(ctx, op)
	dns := list["dns"].(map[string]any)["phone"].(map[string]any)
	if err != nil || list["exits"].(map[string]any)["phone"] != "PIA" || dns["direct"] != true || !strings.Contains(str(dns["text"]), "by itself") {
		t.Fatal(list, err)
	}
	me := aboutMe(ctx, op)
	if me["direct_exit"] != "PIA" || me["exit"] != "" || !slices.Equal(me["networks"].([]string), got["networks"].([]string)) { // older apps take over what is in "exit"
		t.Fatal(me)
	}

	// Another choice ends it. What older versions knew is locked first, and cannot undo the choice later.
	h.calls = nil
	if _, err := AppSetExit(ctx, op, "office"); err != nil {
		t.Fatal(err)
	}
	slices.Sort(h.calls[:2])
	if want := []string{"exit-direct old PIA", "exit-direct tv PIA", "exit-set phone office"}; !slices.Equal(h.calls, want) {
		t.Fatal(h.calls)
	}
	if me := aboutMe(ctx, op); me["direct_exit"] != nil || me["exit"] != "office" || !h.direct["tv"] {
		t.Fatal(me, h.direct)
	}
	if err := p.LockDirect(ctx, op.Helper); err != nil || len(h.calls) != 3 || p.load().Direct != nil {
		t.Fatal("the hand-over is not over:", err, h.calls, p.load().Direct)
	}

	// While the firewall refuses, it is tried again.
	if err := p.save(providerData{Links: links, Direct: map[string]string{"tv": "PIA"}}); err != nil {
		t.Fatal(err)
	}
	h.fails = "exit-direct"
	if err := p.LockDirect(ctx, op.Helper); err == nil || p.load().Direct["tv"] != "PIA" {
		t.Fatal("a device was forgotten")
	}
}

// Chosen on the page: for a device whose app connects by itself this server closes first and carries nothing, not even
// until the app has seen it. Any other device can only go out through this server.
func TestAChoiceOnThePageLocksFirst(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	h := &exitHelper{exits: map[string]any{}, direct: map[string]bool{}}
	page := NewOpContext(config.Config{State: dir, ActionLog: filepath.Join(dir, "actions.log")}, h)
	app := page
	app.AppToken, app.CallerIP = DeviceToken("phone"), "10.8.0.2"
	choose := func(node string, home *bool, itself bool, want string) {
		t.Helper()
		h.calls = nil
		got, err := setExit(ctx, page, setExitInput{Device: "phone", Node: node, Fallback: home})
		if err != nil || got["by_itself"] != itself || !slices.Equal(h.calls, []string{want}) {
			t.Fatal(got, err, h.calls)
		}
	}
	aboutMe(ctx, app)
	choose("PIA", nil, false, "exit-set phone PIA") // the app of before 4.4 would not take it over
	app.Straight = true
	aboutMe(ctx, app)
	choose("PIA", nil, true, "exit-direct phone PIA")
	if me := aboutMe(ctx, app); me["direct_exit"] != "PIA" || me["exit"] != "" {
		t.Fatal("the app does not hear of it:", me)
	}
	choose("office", nil, false, "exit-set phone office")
	yes := true
	choose("PIA", &yes, false, "exit-set phone PIA home")
	choose("", nil, false, "exit-set phone")
	if err := page.Meta.Set("phone", func(e map[string]any) { e["app"] = "the key of before" }); err != nil {
		t.Fatal(err)
	}
	choose("PIA", nil, false, "exit-set phone PIA") // another device by now: nobody knows whether it has the app
}

// A backup has the exits but not the account. A PIA exit stays one that devices reach by themselves: they are refused,
// and never sent through this server instead. Adding the account again brings the exit back under its name.
func TestAfterABackupCameBack(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	h := &exitHelper{exits: map[string]any{"phone": "PIA"}, direct: map[string]bool{"phone": true}}
	op := NewOpContext(config.Config{State: dir, ActionLog: filepath.Join(dir, "actions.log")}, h)
	phone := op
	phone.AppToken, phone.CallerIP = DeviceToken("phone"), "10.8.0.2"
	const key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	if me := aboutMe(ctx, phone); !slices.Equal(me["direct"].([]string), []string{"PIA"}) || me["direct_exit"] != "PIA" {
		t.Fatal("it counts as an exit that only this server reaches:", me)
	}
	if got, err := DirectExit(ctx, phone, "PIA", key, false); got != nil || err == nil || !strings.Contains(err.Error(), "account") || len(h.calls) > 0 || !h.direct["phone"] {
		t.Fatal("not refused, or the lock is gone:", got, err, h.calls)
	}
	if list, err := linksList(ctx, op); err != nil || !strings.Contains(str(rows(list["nodes"])[0]["problem"]), "add it again") {
		t.Fatal("the page does not say what to do:", list, err)
	}
	op.Providers.Places = func(context.Context) ([]pia.Place, error) { return []pia.Place{{ID: "be", Name: "Belgium"}}, nil }
	op.Providers.Connect = func(context.Context, string, string, string, string) (pia.Link, error) {
		return pia.Link{Pub: "P", Endpoint: "192.0.2.1:1337", Address: "10.20.30.41", Ask: "10.0.0.243", Place: "Belgium"}, nil
	}
	if got, err := providerAdd(ctx, op, providerAddInput{Kind: "pia", Place: "be", Username: "p1", Password: "word"}); err != nil || got.(map[string]any)["name"] != "PIA" {
		t.Fatal(got, err)
	}
	if got, err := DirectExit(ctx, phone, "PIA", key, false); err != nil || got["name"] != "PIA" {
		t.Fatal(got, err)
	}
}
