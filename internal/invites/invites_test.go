package invites

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStateAndCreateLookup(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	path := filepath.Join(t.TempDir(), "invites.json")
	store := &Store{Path: path, Now: func() time.Time { return now }}

	rec, tok, err := store.Create("laptop", "24h", "admin")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !TokenRe.MatchString(tok) {
		t.Fatalf("token %q failed TokenRe", tok)
	}
	if State(rec, now.Unix()) != "active" {
		t.Fatalf("expected active, got %s", State(rec, now.Unix()))
	}
	// Raw token must never be written to disk.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), tok) {
		t.Fatal("raw invite token must not be stored on disk")
	}
	found := store.Lookup(tok)
	if found == nil || found.Client != "laptop" {
		t.Fatalf("Lookup failed: %+v", found)
	}
	if State(found, now.Unix()+86401) != "expired" {
		t.Fatal("expected expired after 24h")
	}
}

func TestRequestLimiter(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	rl := NewRequestLimiter(2, 60)
	rl.Now = func() time.Time { return now }

	if !rl.Allow("1.2.3.4") || !rl.Allow("1.2.3.4") {
		t.Fatal("first two requests should be allowed")
	}
	if rl.Allow("1.2.3.4") {
		t.Fatal("third request within window must be blocked")
	}
	now = now.Add(61 * time.Second)
	if !rl.Allow("1.2.3.4") {
		t.Fatal("request after window should be allowed")
	}
}
