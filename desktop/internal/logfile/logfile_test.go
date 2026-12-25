package logfile

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRotationKeepsOneOldCopy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")
	l, err := open(path, 140)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		l.Logf("line %d %s", i, strings.Repeat("x", 30))
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"app.log", "app.log.old"} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if fi.Size() > 140 {
			t.Errorf("%s is %d bytes, over 140", name, fi.Size())
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 600", name, fi.Mode().Perm())
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Fatalf("files = %v, want exactly app.log and app.log.old", entries)
	}
}

func TestLogfCleansLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Logf("one\ntwo\r\nthree\tfour%cnul", '\x00')
	_ = l.Close()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Count(text, "\n") != 1 {
		t.Fatalf("log has %d lines: %q", strings.Count(text, "\n"), text)
	}
	if strings.ContainsAny(text, "\r\t\x00") {
		t.Fatalf("log has raw control characters: %q", text)
	}
	if !strings.Contains(text, "one two  three fournul") {
		t.Fatalf("cleaned line = %q", text)
	}
	var nilLog *Logger
	nilLog.Logf("nothing")
	if err := nilLog.Close(); err != nil {
		t.Fatal(err)
	}
}
