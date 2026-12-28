package history

import (
	"os"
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
	if err := s.Add(now, "client_expired", "a", "x"); err != nil {
		t.Error(err)
	}
	// 500, then 200 after the counters began again
	hour := HourFloor(now - 300)
	if sums, hours := s.TrafficBetween(0, now), s.Hourly(0); sums["a"].RX != 700 || hours["a"][hour]+hours["a"][hour+3600] < 700 {
		t.Error(sums, hours)
	}
	if events := s.Connections(0); len(events) != 2 || events["a"][0].Type != "client_offline" || events["b"][0].Type != "client_online" {
		t.Error(events)
	}
	if off, on, shake := s.LastOffline(0), s.OnlineStarts(0), s.LastSeen(); off["a"] != now || on["b"] != now-120 || on["a"] != 0 || shake["b"] != now-121 {
		t.Error(now, off, on, shake)
	}
	if rates := s.RecentRates(now - 241); rates["a"].RX != 0 {
		t.Error("a rate over counters that began again:", rates)
	}
}

func TestMissingAndDamaged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.db")
	if got := New(path).LastSeen(); len(got) != 0 {
		t.Error(got)
	}
	if err := os.WriteFile(path, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := New(path).LastSeen(); len(got) != 0 {
		t.Error(got)
	}
}
