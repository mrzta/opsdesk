package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFromEnvDefaults(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pyproject.toml"), []byte("[project]\nname = \"opsdesk\"\nversion = \"3.3.0\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := FromEnv(dir, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.AppPort != 8090 {
		t.Fatalf("port = %d, want 8090", cfg.AppPort)
	}
	if cfg.Auth != "password" {
		t.Fatalf("auth = %q, want password", cfg.Auth)
	}
	if cfg.Backend != "system" {
		t.Fatalf("backend = %q, want system", cfg.Backend)
	}
	if cfg.Version != "3.3.0" {
		t.Fatalf("version = %q, want 3.3.0", cfg.Version)
	}
	if cfg.HelperSocket != DefaultHelperSocket {
		t.Fatalf("helper socket = %q, want %q", cfg.HelperSocket, DefaultHelperSocket)
	}
}

func TestFromEnvInvalidAuth(t *testing.T) {
	_, err := FromEnv(".", func(k string) (string, bool) {
		if k == "OPSDESK_VPN_AUTH" {
			return "magic", true
		}
		return "", false
	})
	if err == nil {
		t.Fatal("expected error for invalid OPSDESK_VPN_AUTH")
	}
}
