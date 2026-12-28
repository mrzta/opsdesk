package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestFetchValidationAndSHA256(t *testing.T) {
	payload := []byte("backup-bytes")
	sum := sha256.Sum256(payload)
	want := hex.EncodeToString(sum[:])

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer ts.Close()

	out := filepath.Join(t.TempDir(), "backup.tar")

	// Plain http without pin must fail.
	if err := fetch(ts.URL, out, ""); err == nil {
		t.Fatal("expected error for unpinned http URL")
	}
	// Non-http scheme must fail.
	if err := fetch("file:///etc/passwd", out, ""); err == nil {
		t.Fatal("expected error for file:// URL")
	}
	// Wrong SHA256 must fail.
	if err := fetch(ts.URL, out, "0000"); err == nil {
		t.Fatal("expected error for bad sha256")
	}
	// Matching SHA256 succeeds and writes payload.
	if err := fetch(ts.URL, out, want); err != nil {
		t.Fatalf("fetch failed: %v", err)
	}
	got, err := os.ReadFile(out)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("unexpected file contents: %q (err=%v)", got, err)
	}
}
