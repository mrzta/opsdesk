package history

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCollect(t *testing.T) {
	s, now := New(filepath.Join(t.TempDir(), "history.db")), int64(1_800_000_000)
	step := func(want string, since int64, up bool, clients, peers []any) {
		t.Helper()
		now += 60
		got, err := s.Collect(map[string]any{"interface": map[string]any{"up": up}, "clients": clients, "peers": peers}, since, now, 180)
		if err != nil {
			t.Fatal(err)
		}
		var kinds []string
		for _, e := range got {
			kinds = append(kinds, e.Type)
		}
		if strings.Join(kinds, " ") != want {
			t.Errorf("%v instead of %s", kinds, want)
		}
	}
	device := func(name string, on bool) any {
		return map[string]any{"name": name, "pubkey": "k" + name, "enabled": on}
	}
	peer := func(name string, rx float64, ago int64) any {
		return map[string]any{"pubkey": "k" + name, "rx": rx, "tx": 1.0, "handshake": float64(now + 60 - ago)}
	}
	step("", 5, true, []any{device("a", true)}, []any{peer("a", 1000, 10)})
	step("client_added", 5, true, []any{device("a", true), device("b", false)}, []any{peer("a", 1500, 10)})
	step("server_restarted client_offline client_enabled client_online", 6, true, []any{device("a", true), device("b", true)},
		[]any{peer("a", 200, 999), peer("b", 1, 1)})
	step("tunnel_down client_disabled client_removed", 0, false, []any{device("a", false)}, nil)
	step("tunnel_up", 6, true, []any{device("a", false)}, nil)
	sums, err := s.TrafficBetween(0, now)
	if err != nil || sums["a"].RX != 700 { // 500, then 200 after the counters began again
		t.Error(sums, err)
	}
	if err := s.Add(now, "client_expired", "a", "x"); err != nil {
		t.Error(err)
	}
	if rows, err := s.EventRows(0); err != nil || len(rows) == 0 {
		t.Error(rows, err)
	}
}
