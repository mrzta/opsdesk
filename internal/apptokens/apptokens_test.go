package apptokens

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCreateVerifyRevoke(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	path := filepath.Join(t.TempDir(), "app-tokens.json")
	store := NewStore(path)
	store.Now = func() time.Time { return now }

	raw, tok, err := store.Create("My Windows PC", 90, "manage", "laptop")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !strings.HasPrefix(raw, Prefix) || !TokenIDRe.MatchString(tok.ID) {
		t.Fatalf("unexpected token/id: %q / %q", raw, tok.ID)
	}
	// Raw token must never be written to disk.
	disk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(disk), raw) {
		t.Fatal("raw app token leaked onto disk")
	}

	got := store.Verify(raw, "10.8.0.2")
	if got == nil || got.Device != "laptop" || got.Scope != "manage" {
		t.Fatalf("Verify failed: %+v", got)
	}
	if !WriteScopeAllowed(got, "app.set_exit") || !WriteScopeAllowed(got, "logs.send") {
		t.Fatal("manage scope should allow app.set_exit and logs.send")
	}
	if WriteScopeAllowed(&Token{Scope: "look"}, "app.set_exit") {
		t.Fatal("look scope must not allow writes")
	}
	if !store.ValidHash(got.Hash) {
		t.Fatal("expected ValidHash true")
	}
	if !store.Revoke(tok.ID) {
		t.Fatal("expected Revoke true")
	}
	if store.Verify(raw, "10.8.0.2") != nil {
		t.Fatal("revoked token must not verify")
	}
}

func TestExtractBearerToken(t *testing.T) {
	present, tok := ExtractBearerToken("bearer odk_abc123")
	if !present || tok != "odk_abc123" {
		t.Fatalf("got (%v, %q)", present, tok)
	}
	present, tok = ExtractBearerToken("Basic xyz")
	if present || tok != "" {
		t.Fatalf("non-bearer should return (false, \"\"), got (%v, %q)", present, tok)
	}
}

func TestAppTokenThrottleOnIPChange(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	path := filepath.Join(t.TempDir(), "app-tokens.json")
	store := NewStore(path)
	store.Now = func() time.Time { return now }

	raw, _, err := store.Create("Throttle App", 90, "look", "")
	if err != nil {
		t.Fatal(err)
	}
	// First verify records last_used & last_ip.
	got := store.Verify(raw, "192.0.2.1")
	if got == nil || got.LastIP != "192.0.2.1" {
		t.Fatalf("expected initial LastIP=192.0.2.1, got %+v", got)
	}
	// 10 s later from a DIFFERENT IP: must NOT rewrite app-tokens.json.
	now = now.Add(10 * time.Second)
	got2 := store.Verify(raw, "198.51.100.2")
	if got2 == nil || got2.LastIP != "192.0.2.1" {
		t.Fatalf("expected LastIP unchanged within 60s, got %+v", got2)
	}
	// 60 s later: updates last_used & last_ip.
	now = now.Add(50 * time.Second)
	got3 := store.Verify(raw, "198.51.100.2")
	if got3 == nil || got3.LastIP != "198.51.100.2" {
		t.Fatalf("expected LastIP updated after 60s, got %+v", got3)
	}
}
