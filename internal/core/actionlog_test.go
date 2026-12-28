package core

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestActionLogHasAnEnd(t *testing.T) {
	l := &ActionLog{Path: filepath.Join(t.TempDir(), "actions.log")}
	full := bytes.Repeat([]byte("as before\n"), logMost/10+1)
	if err := os.WriteFile(l.Path, full, 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		l.Record("login", "-", "192.0.2.1", "", "failed")
	}
	now, _ := os.ReadFile(l.Path)
	old, _ := os.ReadFile(l.Path + ".1")
	if bytes.Count(now, []byte("action=login")) != 2 || bytes.Count(now, []byte("\n")) != 2 || !bytes.Equal(old, full) {
		t.Errorf("%d bytes now, %d in the older one", len(now), len(old))
	}
}
