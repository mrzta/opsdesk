package actionlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecordSanitizesNewlinesAndPreservesOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "actions.log")
	l := &Logger{
		Path: path,
		Now:  func() time.Time { return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) },
	}
	l.Record("client_add", "admin", "127.0.0.1", "bad\nline", "ok",
		Field{Key: "z_first", Value: "1"},
		Field{Key: "a_second", Value: "2"},
	)

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 sanitized line, got %d: %q", len(lines), string(data))
	}
	zIdx := strings.Index(lines[0], "z_first=1")
	aIdx := strings.Index(lines[0], "a_second=2")
	if zIdx < 0 || aIdx < 0 || zIdx > aIdx {
		t.Fatalf("expected call-order fields (z_first before a_second), got %q", lines[0])
	}
	if !strings.Contains(lines[0], "client=bad line") {
		t.Fatalf("unexpected log line: %q", lines[0])
	}
}
