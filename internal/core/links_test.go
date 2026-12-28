package core

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/clientmeta"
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
	}
	dns := map[string]any{}
	for device, on := range h.direct {
		if on {
			dns[device] = map[string]any{"state": "direct", "servers": []string{}}
		}
	}
	nodes := []any{map[string]any{"name": "PIA", "exit": true, "lost": 0}, map[string]any{"name": "office", "exit": true, "lost": 0}}
	return json.Marshal(map[string]any{"nodes": nodes, "exits": h.exits, "dns": dns, "lans": []any{map[string]any{"net": "192.168.7.0/24"}}})
}

func (h *exitHelper) JSON(ctx context.Context, dst any, argv ...string) error {
	out, err := h.Call(ctx, argv, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(out, dst)
}

// A device that connects to its exit by itself is locked out here before it gets its connection, and that is where
// the lists say so.
func TestADirectExitLocksFirst(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	h := &exitHelper{exits: map[string]any{}, direct: map[string]bool{}}
	p := NewProviders(filepath.Join(dir, "vpn-providers.json"), dir, false)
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
	p.connect = func(context.Context, string, string, string, string) (pia.Link, error) {
		if h.direct["phone"] {
			t.Error("locked before there is another way")
		}
		return pia.Link{Pub: "P", Endpoint: "192.0.2.1:1337", Address: "10.20.30.41", Ask: "10.0.0.243"}, refused
	}
	phone := map[string]any{"name": "phone", "ip": "10.8.0.2", "pubkey": "K"}
	op := OpContext{Helper: h, Providers: p, AppToken: DeviceToken("phone"), CallerIP: "10.8.0.2", Cache: &Cache{},
		AppTokens: apptokens.NewStore(filepath.Join(dir, "tokens.json")), Meta: clientmeta.NewStore(filepath.Join(dir, "clients.json"), nil),
		Snapshot:   func(context.Context) (map[string]any, error) { return map[string]any{"clients": []any{phone}}, nil },
		FindClient: func(context.Context, string) (map[string]any, error) { return phone, nil }}
	const key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

	if got, err := DirectExit(ctx, op, "office", key); got != nil || err != nil || len(h.calls) > 0 {
		t.Fatal("a file has one key, for this server alone:", got, err, h.calls)
	}
	refused = errors.New("no answer")
	if got, err := DirectExit(ctx, op, "PIA", key); got != nil || err == nil || len(h.calls) > 0 {
		t.Fatal("locked although the provider said no:", got, err, h.calls)
	}
	refused, h.fails = nil, "exit-direct"
	if got, err := DirectExit(ctx, op, "PIA", key); got != nil || err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatal("it got its connection without the lock:", got, err)
	}
	h.fails, h.calls = "", nil
	got, err := DirectExit(ctx, op, "PIA", key)
	if err != nil || got["address"] != "10.20.30.41" || !slices.Equal(got["networks"].([]string), []string{"10.8.0.0/24", "192.168.6.0/23"}) ||
		!slices.Equal(h.calls, []string{"exit-direct phone PIA"}) {
		t.Fatal(got, err, h.calls)
	}
	list, err := linksList(ctx, op)
	dns := list["dns"].(map[string]any)["phone"].(map[string]any)
	if err != nil || list["exits"].(map[string]any)["phone"] != "PIA" || dns["direct"] != true || !strings.Contains(str(dns["text"]), "by itself") {
		t.Fatal(list, err)
	}
	if me := aboutMe(ctx, op); me["direct_exit"] != "PIA" || me["exit"] != "" { // older apps take over what is in "exit"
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
	if err := p.LockDirect(ctx, h); err != nil || len(h.calls) != 3 || p.load().Direct != nil {
		t.Fatal("the hand-over is not over:", err, h.calls, p.load().Direct)
	}

	// While the firewall refuses, it is tried again.
	if err := p.save(providerData{Links: links, Direct: map[string]string{"tv": "PIA"}}); err != nil {
		t.Fatal(err)
	}
	h.fails = "exit-direct"
	if err := p.LockDirect(ctx, h); err == nil || p.load().Direct["tv"] != "PIA" {
		t.Fatal("a device was forgotten")
	}
}
