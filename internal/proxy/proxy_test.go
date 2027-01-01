package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestStripPortAndTrustedProxy(t *testing.T) {
	if got := StripPort("192.0.2.1:1234"); got != "192.0.2.1" {
		t.Fatalf("StripPort v4 = %q", got)
	}
	if got := StripPort("[2001:db8::1]:443"); got != "2001:db8::1" {
		t.Fatalf("StripPort v6 = %q", got)
	}

	trusted := ParseNetworks("127.0.0.1/32, 10.0.0.0/8")

	// Untrusted peer: ignore X-Forwarded-For and X-Forwarded-Host.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "198.51.100.9:5555"
	r.Host = "direct.local:8090"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	r.Header.Set("X-Forwarded-Host", "evil.example")
	if got := ClientIP(r, trusted); got != "198.51.100.9" {
		t.Fatalf("untrusted XFF should be ignored, got %q", got)
	}
	if got := ClientHost(r, trusted); got != "direct.local:8090" {
		t.Fatalf("untrusted XFH should be ignored, got %q", got)
	}

	// Trusted proxy: reverse-walk XFF stopping at first untrusted hop.
	r = httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "127.0.0.1:9999"
	r.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.7, 10.0.0.2")
	r.Header.Set("X-Forwarded-Host", "vpn.example.com")
	if got := ClientIP(r, trusted); got != "203.0.113.7" {
		t.Fatalf("trusted XFF = %q, want 203.0.113.7", got)
	}
	if got := ClientHost(r, trusted); got != "vpn.example.com" {
		t.Fatalf("trusted XFH = %q, want vpn.example.com", got)
	}
}

// Some proxies leave the line of the visitor as it is and add one of their own.
func TestAProxyThatAddsALine(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "127.0.0.1:9999"
	r.Header = http.Header{"X-Forwarded-For": {"10.8.0.9", "203.0.113.7"}, "X-Forwarded-Host": {"evil.example", "vpn.example.com"}}
	trusted := ParseNetworks("127.0.0.1")
	if got := ClientIP(r, trusted); got != "203.0.113.7" {
		t.Errorf("the visitor says who they are: %q", got)
	}
	if got := ClientHost(r, trusted); got != "vpn.example.com" {
		t.Errorf("the visitor says where they are: %q", got)
	}
}
