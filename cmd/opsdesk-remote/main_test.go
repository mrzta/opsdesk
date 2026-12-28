package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunHello(t *testing.T) {
	dir := t.TempDir()
	osRel := filepath.Join(dir, "os-release")
	boot := filepath.Join(dir, "boot_id")
	if err := os.WriteFile(osRel, []byte("ID=ubuntu\nVERSION=\"24.04 LTS\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(boot, []byte("abc-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	code := run(strings.NewReader(`{"op":"hello"}`), &out, osRel, boot)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (out: %s)", code, out.String())
	}
	var reply map[string]any
	if err := json.Unmarshal(out.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if reply["os"] != "ubuntu" || reply["supported"] != true || reply["boot_id"] != "abc-123" || reply["os_version"] != "24.04 LTS" {
		t.Fatalf("unexpected hello reply: %v", reply)
	}
	if sha, _ := reply["sha256"].(string); len(sha) != 64 {
		t.Fatalf("expected 64-char sha256, got %q", sha)
	}
}

func TestRunErrors(t *testing.T) {
	var out bytes.Buffer
	if code := run(strings.NewReader(`{not-json`), &out, "", ""); code != 2 {
		t.Fatalf("bad JSON exit code = %d, want 2", code)
	}
	if !strings.Contains(out.String(), `"bad_json"`) {
		t.Fatalf("expected bad_json error, got %s", out.String())
	}

	out.Reset()
	if code := run(strings.NewReader(`{"op":"patch-status"}`), &out, "", ""); code != 2 {
		t.Fatalf("unmigrated op exit code = %d, want 2", code)
	}
	if !strings.Contains(out.String(), `"not_migrated"`) {
		t.Fatalf("expected not_migrated error, got %s", out.String())
	}
}
