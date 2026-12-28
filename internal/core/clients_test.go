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

func TestListClientsMergesMeta(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "clients.json"), []byte(`{"laptop":{"type":"laptop"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := dispatchHelper{
		replies: map[string]any{
			"snapshot": map[string]any{
				"clients": []any{
					map[string]any{"name": "laptop", "ip": "10.8.0.2"},
					map[string]any{"name": "phone", "ip": "10.8.0.3"},
				},
			},
		},
	}
	op := OpContext{Helper: h}
	op.Config.State = dir

	res, err := ListClients(context.Background(), op)
	if err != nil {
		t.Fatal(err)
	}
	clients, ok := res["clients"].([]map[string]any)
	if !ok || len(clients) != 2 {
		t.Fatalf("unexpected clients: %#v", res)
	}
	meta, ok := clients[0]["meta"].(map[string]any)
	if !ok || meta["type"] != "laptop" {
		t.Fatalf("expected laptop meta merged, got %#v", clients[0])
	}
}
