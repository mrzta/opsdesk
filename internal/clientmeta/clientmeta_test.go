package clientmeta

import (
	"strings"
	"testing"
)

func TestGuessType(t *testing.T) {
	cases := map[string]string{
		"alice-ipad":    "tablet",
		"bob-iphone":    "phone",
		"core-router":   "router",
		"pve-node1":     "server",
		"work-macbook":  "laptop",
		"office-pc-1":   "desktop",
		"livingroom-tv": "tv",
		"mystery":       "other",
	}
	for name, want := range cases {
		if got := GuessType(name); got != want {
			t.Fatalf("GuessType(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestCleanText(t *testing.T) {
	if got := CleanText("  hello   world\n\t!"); got != "hello world !" {
		t.Fatalf("got %q", got)
	}
	long := strings.Repeat("a", 200)
	if got := CleanText(long); len(got) != TextMax {
		t.Fatalf("len = %d, want %d", len(got), TextMax)
	}
}

func TestExpiryStatus(t *testing.T) {
	if got := ExpiryStatus(0, 0, 1000); got["state"] != "none" {
		t.Fatalf("got %v", got)
	}
	if got := ExpiryStatus(1000+7*86400, 0, 1000); got["state"] != "active" || got["label"] != "Temporary · 7 days left" {
		t.Fatalf("got %v", got)
	}
	if got := ExpiryStatus(900, 0, 1000); got["state"] != "expired" || !strings.HasPrefix(got["label"].(string), "Expired on ") {
		t.Fatalf("got %v", got)
	}
}

func TestRoutingLines(t *testing.T) {
	conf := "[Interface]\nPrivateKey = SECRET\nAddress = 10.8.0.2/32\nDNS = 10.8.0.1\nAllowedIPs = 0.0.0.0/0\n"
	lines := RoutingLines(conf)
	if len(lines) != 3 {
		t.Fatalf("expected 3 routing lines, got %v", lines)
	}
}
