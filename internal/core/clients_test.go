package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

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
			"status": map[string]any{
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
