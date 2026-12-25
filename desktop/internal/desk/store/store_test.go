package store

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSettingsRoundTripAndMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	s, err := Load(path)
	if err != nil || s.Address != "" || s.Window.W != 0 {
		t.Fatalf("missing file = %+v, %v", s, err)
	}
	want := Settings{Address: "https://opsdesk.example.com:8090", Window: Place{X: 10, Y: 20, W: 1200, H: 800, Maximized: true}}
	if err := Save(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil || got != want {
		t.Fatalf("load = %+v, %v; want %+v", got, err, want)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %o, want 600", fi.Mode().Perm())
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("leftover files: %v", entries)
	}
	want.Address = "https://other.example.com"
	if err := Save(path, want); err != nil {
		t.Fatal(err)
	}
	got, err = Load(path)
	if err != nil || got.Address != "https://other.example.com" {
		t.Fatalf("overwrite = %+v, %v", got, err)
	}
	if err := os.WriteFile(path, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("bad JSON accepted")
	}
	big := make([]byte, maxSettings+1)
	for i := range big {
		big[i] = ' '
	}
	if err := os.WriteFile(path, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("oversized settings accepted")
	}
}
