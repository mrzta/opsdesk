package server

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/secretbox"
)

type keeper struct {
	box
	staged []byte
}

const plainBackup = "a .tar.gz with PrivateKey = secret"

func (k *keeper) Call(ctx context.Context, argv []string, in []byte) ([]byte, error) {
	switch argv[0] {
	case "backup-create":
		return []byte(plainBackup), nil
	case "backup-stage":
		k.staged = bytes.Clone(in)
		return []byte(`{"id":"upload-20261212-101500-0a1b2c3d"}`), nil
	}
	return k.box.Call(ctx, argv, in)
}

// A backup that leaves the server is locked, and only its password brings it back.
func TestALockedBackup(t *testing.T) {
	k := &keeper{box: box{online: map[string]bool{}}}
	s := serverWith(t, k, 8, 1, "")
	who := s.OpContext
	op := func(id string, in map[string]any) (map[string]any, string) {
		text, _ := json.Marshal(in)
		got, err := s.Registry.Execute(t.Context(), id, who, text)
		out, _ := got.(map[string]any)
		if err != nil {
			return out, err.Error()
		}
		return out, ""
	}
	if _, no := op("backups.create", map[string]any{"password": "short"}); !strings.Contains(no, "10 characters") {
		t.Errorf("a short password: %q", no)
	}
	if _, no := op("backups.create", map[string]any{"password": "a long password"}); !strings.Contains(no, "Confirm") {
		t.Errorf("without the admin's password: %q", no)
	}
	sid, err := s.Sessions.Create("a browser", "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	who.SessionID = sid
	made, no := op("backups.create", map[string]any{"password": "a long password"})
	file, _ := made["data"].([]byte)
	if name, _ := made["filename"].(string); no != "" || !strings.HasSuffix(name, ".tar.gz.locked") || !secretbox.IsLocked(file) || bytes.Contains(file, []byte("PrivateKey")) {
		t.Fatalf("%q %q: %.60q", no, name, file)
	}
	for password, says := range map[string]string{"": "Type the password", "a long passworD": "password is wrong"} {
		if _, no := op("backups.stage", map[string]any{"data": file, "password": password}); !strings.Contains(no, says) || k.staged != nil {
			t.Errorf("with %q: %q, given on: %q", password, no, k.staged)
		}
	}
	if _, no := op("backups.stage", map[string]any{"data": file, "password": "a long password"}); no != "" || string(k.staged) != plainBackup {
		t.Errorf("%q, given on: %q", no, k.staged)
	}
	// The largest backup that can be restored can also be locked.
	big := bytes.Repeat([]byte("a"), core.BackupMost)
	if _, no := op("backups.stage", map[string]any{"data": secretbox.LockFile(big, "a long password"), "password": "a long password"}); no != "" || len(k.staged) != len(big) {
		t.Errorf("the largest: %q, given on: %d bytes", no, len(k.staged))
	}
	if _, no := op("backups.stage", map[string]any{"data": append(big, 'a')}); !strings.Contains(no, "32 MiB") {
		t.Errorf("one byte more: %q", no)
	}
	k.staged = nil // one from before this
	if _, no := op("backups.stage", map[string]any{"data": []byte(plainBackup)}); no != "" || string(k.staged) != plainBackup {
		t.Errorf("a plain one: %q, given on: %q", no, k.staged)
	}
}
