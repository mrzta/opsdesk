package dnsbypass

import "testing"

func TestClassifyDNS(t *testing.T) {
	if got := ClassifyDNS(map[string]any{"via_server": true}, map[string]any{"tunnel": "split"}); got.DNSState != "own" {
		t.Fatalf("split tunnel should be own, got %+v", got)
	}
	if got := ClassifyDNS(map[string]any{"full_tunnel": false}, nil); got.DNSState != "own" {
		t.Fatalf("full_tunnel=false should be own, got %+v", got)
	}
	if got := ClassifyDNS(map[string]any{"via_server": true, "dns": []any{"10.8.0.1"}}, nil); got.DNSState != "via" || got.DNSLabel != "this server" {
		t.Fatalf("expected via/this server, got %+v", got)
	}
	if got := ClassifyDNS(map[string]any{"dns": []any{"1.1.1.1"}}, nil); got.DNSState != "other" {
		t.Fatalf("expected other, got %+v", got)
	}
	if got := ClassifyDNS(nil, nil); got.DNSState != "unknown" || got.DNSLabel != "—" {
		t.Fatalf("expected unknown/—, got %+v", got)
	}
}

func TestByName(t *testing.T) {
	bypass := map[string]any{
		"clients": []any{
			map[string]any{"name": "laptop", "via_server": true},
		},
	}
	m := ByName(bypass)
	if m["laptop"]["via_server"] != true {
		t.Fatalf("unexpected index: %v", m)
	}
}
