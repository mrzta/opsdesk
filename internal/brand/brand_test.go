package brand

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAppName(t *testing.T) {
	dir := t.TempDir()
	if got := LoadAppName(dir); got != DefaultAppName {
		t.Fatalf("missing file fallback = %q, want %q", got, DefaultAppName)
	}
	p := filepath.Join(dir, "desktop", "brand")
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, "brand.json"), []byte(`{"full_name":"My VPN"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LoadAppName(dir); got != "My VPN" {
		t.Fatalf("got %q, want My VPN", got)
	}
}
