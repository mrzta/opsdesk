package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFromEnvDefaults(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pyproject.toml"), []byte("[project]\nname = \"opsdesk\"\nversion = \"4.1.0\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := FromEnv(dir, func(k string) (string, bool) {
		switch k {
		case "OPSDESK_VPN_CANONICAL_URL":
			return "https://vpn.example.com///", true
		case "OPSDESK_HELPER_SOCKET":
			return "/tmp/custom.sock", true
		case "OPSDESK_VPN_BIND":
			return "127.0.0.1 10.8.0.1", true
		default:
			return "", false
		}
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.AppPort != 8090 {
		t.Fatalf("port = %d, want 8090", cfg.AppPort)
	}
	if cfg.Version != "4.1.0" {
		t.Fatalf("version = %q, want 4.1.0", cfg.Version)
	}
	if cfg.HelperSocket != "/tmp/custom.sock" {
		t.Fatalf("helper socket = %q, want /tmp/custom.sock", cfg.HelperSocket)
	}
	if cfg.CanonicalURL != "https://vpn.example.com" {
		t.Fatalf("canonical_url = %q, want trailing slash stripped", cfg.CanonicalURL)
	}
	if cfg.ServerName == "" {
		t.Fatal("expected ServerName to fall back to hostname")
	}
	if len(cfg.BindAddresses) != 2 || cfg.BindAddresses[0] != "127.0.0.1" || cfg.BindAddresses[1] != "10.8.0.1" {
		t.Fatalf("unexpected bind addresses: %v", cfg.BindAddresses)
	}
}

func TestFromEnvRejectsUnspecifiedBind(t *testing.T) {
	for _, bad := range []string{"0.0.0.0", "127.0.0.1 0.0.0.0", "::"} {
		_, err := FromEnv(".", func(k string) (string, bool) {
			if k == "OPSDESK_VPN_BIND" {
				return bad, true
			}
			return "", false
		})
		if err == nil {
			t.Fatalf("expected error for OPSDESK_VPN_BIND=%q", bad)
		}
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
