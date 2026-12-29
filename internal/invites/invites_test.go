package invites

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestLinks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewStore(filepath.Join(t.TempDir(), "invites.json"))
		create := func(client, ttl string) string {
			t.Helper()
			_, token, err := s.Create(client, "", ttl, "admin")
			if err != nil {
				t.Fatal(err)
			}
			return token
		}
		state := func(token, want string) {
			t.Helper()
			if r := s.Lookup(token); r == nil || r.State() != want {
				t.Errorf("%+v is not %s", r, want)
			}
		}
		first := create("laptop", "1h")
		if text, _ := os.ReadFile(s.path); strings.Contains(string(text), first) || s.Lookup("x") != nil || s.Lookup("") != nil {
			t.Error("the token itself is saved, or a wrong one found")
		}
		state(first, "active")
		second := create("laptop", "1h")
		state(first, "revoked")
		if ok, err := s.Open(second, "192.0.2.1", "a\nb"); !ok || err != nil {
			t.Error(ok, err)
		}
		state(second, "used")
		if ok, _ := s.Open(second, "", ""); ok {
			t.Error("a link works twice")
		}
		third := create("phone", "24h")
		time.Sleep(24 * time.Hour)
		state(third, "expired")
		if ok, _ := s.Open(third, "", ""); ok {
			t.Error("a link works too late")
		}
		if r, err := s.RevokeClient("nobody"); r != nil || err != nil {
			t.Error(r, err)
		}
		if r, err := s.RevokeClient("phone"); r == nil || err != nil {
			t.Error(r, err)
		}
		time.Sleep(forgetSecs * time.Second)
		state(third, "revoked")
		time.Sleep(time.Second)
		if s.Lookup(third) != nil {
			t.Error("a link is kept for ever")
		}
	})
}
