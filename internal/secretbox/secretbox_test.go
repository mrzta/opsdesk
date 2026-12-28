package secretbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSealUnsealRoundTripAndPurpose(t *testing.T) {
	dir := t.TempDir()
	sealed, err := Seal("super-secret", "alerts.smtp.password", dir)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if !IsSealed(sealed) {
		t.Fatalf("expected sealed prefix, got %q", sealed)
	}
	// Already sealed value comes back unchanged.
	again, err := Seal(sealed, "alerts.smtp.password", dir)
	if err != nil || again != sealed {
		t.Fatalf("re-seal changed value: %q vs %q (err=%v)", again, sealed, err)
	}
	plain, err := Unseal(sealed, "alerts.smtp.password", dir)
	if err != nil || plain != "super-secret" {
		t.Fatalf("Unseal = %q, err=%v", plain, err)
	}
	// Wrong purpose must fail.
	if _, err := Unseal(sealed, "other.purpose", dir); err == nil {
		t.Fatal("expected decryption failure for wrong purpose")
	}
	if got := UnsealOrBlank(sealed, "other.purpose", dir); got != "" {
		t.Fatalf("expected blank on wrong purpose, got %q", got)
	}
	// Plain value passes through unchanged.
	if got, err := Unseal("plain", "p", dir); err != nil || got != "plain" {
		t.Fatalf("plain passthrough failed: %q %v", got, err)
	}
}

func TestKeyFileMissingAndDamaged(t *testing.T) {
	dir := t.TempDir()
	if _, err := Unseal("enc:v1:AAAA", "p", dir); err == nil {
		t.Fatal("expected error when key file is missing")
	}
	if err := os.WriteFile(filepath.Join(dir, "master.key"), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Seal("x", "p", dir); err == nil {
		t.Fatal("expected error for damaged key file")
	}
}
