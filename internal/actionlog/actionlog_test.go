package actionlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecordSanitizesNewlines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "actions.log")
	l := &Logger{
		Path: path,
		Now:  func() time.Time { return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) },
	}
	l.Record("client_add", "admin", "127.0.0.1", "bad\nline", "ok", map[string]any{"tunnel": "full"})

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 sanitized line, got %d: %q", len(lines), string(data))
	}
	if !strings.Contains(lines[0], "client=bad line") || !strings.Contains(lines[0], "tunnel=full") {
		t.Fatalf("unexpected log line: %q", lines[0])
	}
}
