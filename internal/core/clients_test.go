package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type dispatchHelper struct {
	replies map[string]any
	errs    map[string]error
}

func (d dispatchHelper) Call(_ context.Context, argv []string, _ []byte) ([]byte, error) {
	cmd := ""
	if len(argv) > 0 {
		cmd = argv[0]
	}
	if err := d.errs[cmd]; err != nil {
		return nil, err
	}
	return json.Marshal(d.replies[cmd])
}

func (d dispatchHelper) JSON(ctx context.Context, dst any, argv ...string) error {
	raw, err := d.Call(ctx, argv, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func TestValidClientName(t *testing.T) {
	valid := []string{"laptop", "phone-1", "a", "work.pc_2"}
	for _, name := range valid {
		if !ValidClientName(name) {
			t.Fatalf("expected %q to be valid", name)
		}
	}
	invalid := []string{"", "server", "123", "-bad", "waytoolongclientname"}
	for _, name := range invalid {
		if ValidClientName(name) {
			t.Fatalf("expected %q to be invalid", name)
		}
	}
}

func TestListClientsAllCases(t *testing.T) {
	now := float64(1_700_000_500)
	dir := t.TempDir()
	meta := map[string]any{
		"version": 1,
		"clients": map[string]any{
			"laptop":   map[string]any{"tunnel": "full", "type": "laptop", "expires_at": int64(now) - 10},
			"disabled": map[string]any{"tunnel": "split", "type": "server"},
		},
		"places": map[string]any{"203.0.113.5": "Home"},
	}
	raw, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(dir, "clients.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	damagedDB := filepath.Join(dir, "damaged.db")
	if err := os.WriteFile(damagedDB, []byte("corrupt sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}

	h := dispatchHelper{
		replies: map[string]any{
			"snapshot": map[string]any{
				"clients": []any{
					map[string]any{"name": "laptop", "pubkey": "K1", "ip": "10.8.0.2", "ip6": "fd00::2", "enabled": true, "created": 1_700_000_000},
					map[string]any{"name": "disabled", "pubkey": "K2", "ip": "10.8.0.3", "enabled": false, "created": 1_700_000_100},
					map[string]any{"name": "never", "pubkey": "K3", "ip": "10.8.0.4", "enabled": true, "created": 1_700_000_200},
				},
				"peers": []any{
					map[string]any{"pubkey": "K1", "endpoint": "203.0.113.5:51000", "handshake": int64(now) - 30, "rx": 1024, "tx": 2048},
				},
			},
			"status": map[string]any{"since": 1_699_000_000},
		},
	}

	for _, dbPath := range []string{filepath.Join(dir, "missing.db"), damagedDB} {
		op := OpContext{Helper: h, CallerIP: "10.8.0.2"}
		op.Config.State = dir
		op.Config.HistoryDB = dbPath

		res, err := ListClients(context.Background(), op, true, &now)
		if err != nil {
			t.Fatalf("db=%s err=%v", dbPath, err)
		}
		if res["time"] != int64(now) || res["interface_since"] != int64(1_699_000_000) {
			t.Fatalf("unexpected envelope: %v", res)
		}
		clients := res["clients"].([]map[string]any)
		if len(clients) != 3 {
			t.Fatalf("expected 3 clients, got %d", len(clients))
		}
		// laptop: online, expired badge, place Home, IPv6, this_device=true
		lap := clients[0]
		if lap["online"] != true || lap["from_place"] != "Home" || lap["ip6"] != "fd00::2" || lap["this_device"] != true {
			t.Fatalf("unexpected laptop row: %+v", lap)
		}
		if lap["expiry"].(map[string]any)["state"] != "expired" {
			t.Fatalf("expected expired state on laptop, got %v", lap["expiry"])
		}
		if _, hasOld := lap["device_type"]; hasOld {
			t.Fatal("invented field device_type must not be present")
		}
		// disabled: state=disabled
		if clients[1]["state"] != "disabled" || clients[1]["this_device"] != false {
			t.Fatalf("unexpected disabled row: %+v", clients[1])
		}
		// never: state=never
		if clients[2]["state"] != "never" || clients[2]["state_text"] != "Never connected" {
			t.Fatalf("unexpected never row: %+v", clients[2])
		}
	}
}
