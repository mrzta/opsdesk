package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestAlertsGetRedactsSecrets(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "alerts.json"), []byte(`{"webhook":{"enabled":true,"secret":"topsecret"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "alerts-state.json"), []byte(`{"last_delivery":{"ok":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	op := OpContext{}
	op.Config.State = dir

	res := AlertsGet(context.Background(), op)
	settings := res["settings"].(map[string]any)
	wh := settings["webhook"].(map[string]any)
	if wh["secret"] != "" || wh["secret_set"] != true {
		t.Fatalf("expected secret redacted with secret_set=true, got %v", wh)
	}
	last := res["last_delivery"].(map[string]any)
	if last["ok"] != true {
		t.Fatalf("unexpected last_delivery: %v", last)
	}
}
