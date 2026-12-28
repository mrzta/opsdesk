package apptokens

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestTokens(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewStore(filepath.Join(t.TempDir(), "app-tokens.json"))
		text, made, err := s.Create("PC laptop", "manage", "laptop", 600)
		if err != nil || !made.MayWrite() {
			t.Fatal(made, err)
		}
		if saved, _ := os.ReadFile(s.path); strings.Contains(string(saved), text) {
			t.Error("the token itself is saved")
		}
		if got := s.Verify(text, "192.0.2.1"); got == nil || got.Device != "laptop" || got.LastIP != "192.0.2.1" || s.Verify(text+"x", "") != nil || s.Verify("", "") != nil {
			t.Error("the wrong token is let in", got)
		}
		time.Sleep(59 * time.Second)
		if got := s.Verify(text, "192.0.2.2"); got.LastIP != "192.0.2.1" {
			t.Error("written more than once a minute")
		}
		time.Sleep(time.Second)
		if got := s.Verify(text, "192.0.2.2"); got.LastIP != "192.0.2.2" {
			t.Error("where it was used last is not noted")
		}
		if err := s.Keep(made.ID); err != nil {
			t.Fatal(err)
		}
		trial, _, _ := s.Create("Other", "look", "", 600)
		time.Sleep(600 * time.Second)
		if s.Verify(trial, "") != nil || !s.Valid(&made) {
			t.Error("a trial ends after ten minutes, unless it is kept")
		}
		if gone, err := s.Revoke(func(x Token) bool { return x.ID == made.ID }); len(gone) != 1 || err != nil || s.Valid(&made) {
			t.Error("a revoked token is still good", gone, err)
		}
		for range MaxTokens {
			if _, _, err := s.Create("App", "look", "", 0); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := s.Create("App", "look", "", 0); err != errFull || s.EnsureRoom() != errFull {
			t.Error("one too many", err)
		}
		for range 10 {
			s.TakeExitChange("a")
		}
		if s.TakeExitChange("a") || !s.TakeExitChange("b") {
			t.Error("ten changes in a minute")
		}
	})
	old := NewStore(filepath.Join(t.TempDir(), "app-tokens.json"))
	if err := os.WriteFile(old.path, []byte(`[{"id":"tok-1","expires":9999999999}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if rows := old.List(); len(rows) != 1 || rows[0].Scope != "look" || rows[0].MayWrite() {
		t.Errorf("one of the first versions: %+v", rows)
	}
	for header, want := range map[string]string{"bearer odk_abc ": "odk_abc", "Bearer": "", "Basic xyz": "no", "": "no", "Bearers x": "no"} {
		if token, ok := Bearer(header); ok != (want != "no") || ok && token != want {
			t.Errorf("%q: %q %v", header, token, ok)
		}
	}
}
