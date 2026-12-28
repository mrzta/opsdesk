package jsonstate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteAndReadJSON(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	in := map[string]any{"name": "opsdesk", "count": float64(3)}
	if err := WriteJSON(p, in); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var out map[string]any
	exists, err := ReadJSON(p, &out)
	if err != nil || !exists {
		t.Fatalf("ReadJSON: exists=%v err=%v", exists, err)
	}
	if out["name"] != "opsdesk" || out["count"] != float64(3) {
		t.Fatalf("unexpected data: %v", out)
	}
}

func TestReadJSONMissing(t *testing.T) {
	p := filepath.Join(t.TempDir(), "missing.json")
	var out map[string]any
	exists, err := ReadJSON(p, &out)
	if err != nil || exists {
		t.Fatalf("expected missing file (false, nil), got (%v, %v)", exists, err)
	}
}

func TestReadJSONDamagedKeepsBackup(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(p, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	exists, err := ReadJSON(p, &out)
	if !exists || err == nil {
		t.Fatalf("expected damaged error, got exists=%v err=%v", exists, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "broken.json.damaged-") {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected damaged backup copy beside broken.json")
	}
}
