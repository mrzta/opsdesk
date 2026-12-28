package core

import (
	"testing"
	"time"
)

func TestMinutesUntilTomorrow(t *testing.T) {
	for _, c := range []struct {
		hour, minute, want int
	}{{23, 0, 7 * 60}, {6, 0, 24 * 60}, {0, 0, 24 * 60}, {23, 59, 6*60 + 1}} {
		if got := minutesUntilTomorrow(time.Date(2026, 12, 31, c.hour, c.minute, 0, 0, time.UTC)); got != c.want {
			t.Errorf("%d:%d: %d", c.hour, c.minute, got)
		}
	}
}

func TestStatesOfTheNetwork(t *testing.T) {
	up := map[string]any{"interface": "up", "port": 51820.0, "configured_port": 51820.0, "peer_count": 1.0, "expected_peers": 1.0}
	for want, change := range map[string]map[string]any{
		"up": {}, "down": {"interface": ""}, "unknown": {"error": "x"}, "partial": {"port": 1.0},
	} {
		st := map[string]any{}
		for _, m := range []map[string]any{up, change} {
			for k, v := range m {
				st[k] = v
			}
		}
		if got := vpnState(st)["key"]; got != want {
			t.Errorf("VPN: %v instead of %s", got, want)
		}
	}
	srv := map[string]any{}
	for _, step := range []struct {
		key   string
		value any
		state string
	}{{"x", 1.0, "off"}, {"installed", true, "off"}, {"configured", true, "stopped"}, {"running", true, "not_answering"}, {"ready", true, "stale"}, {"paused_until", 9.0, "paused"}} {
		srv[step.key] = step.value
		if got := dnsState(srv, 2)["key"]; got != step.state {
			t.Errorf("DNS with %s: %v instead of %s", step.key, got, step.state)
		}
	}
	lan := map[string]any{"lan_subnet": "192.168.1.0/24"}
	if !onLAN(lan, "192.168.1.7:5000") || onLAN(lan, "203.0.113.5:5000") || onLAN(lan, "") {
		t.Error("the server's own network is not told apart")
	}
}
