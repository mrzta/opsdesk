package link

import (
	"os"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	data, err := os.ReadFile("../../vpn/wire/testdata/code.txt")
	if err != nil {
		t.Fatal(err)
	}
	code, tok := strings.TrimSpace(string(data)), strings.Repeat("a1", 24)
	cert := strings.Repeat("0f", 32)

	// With the VPN's code, broken into lines by a terminal; an address can be an IP or a name.
	long := "https://203.0.113.9:8090/setup?token=" + tok + "#" + code
	l, err := Parse(" " + long[:80] + "\r\n" + long[80:200] + "\n  " + long[200:] + "\n")
	if err != nil || l.Origin != "https://203.0.113.9:8090" || l.Token != tok || l.Code != code || len(l.Cert) != 64 || l.OnlyThere() {
		t.Fatalf("with a code: %+v, %v", l, err)
	}
	l, err = Parse("https://VPN.example.com:8090/setup?token=" + tok + "#cert=" + strings.ToUpper(cert))
	if err != nil || l.Origin != "https://vpn.example.com:8090" || l.Cert != cert || l.Code != "" {
		t.Fatalf("with a certificate: %+v, %v", l, err)
	}
	// The one in the server's log.
	if l, err = Parse("https://127.0.0.1:8090/setup?token=" + tok); err != nil || l.Cert != "" || !l.OnlyThere() {
		t.Fatalf("from the log: %+v, %v", l, err)
	}

	for _, bad := range []string{
		long[:len(long)-9], // cut off
		"https://203.0.113.9:8090/setup?token=" + tok + "#cert=12",
		"https://203.0.113.9:8090/setup?token=" + tok + "#other",
		"https://203.0.113.9:8090/setup?token=",
		"https://203.0.113.9:8090/setup?token=a/../b/c/d/e",
		"http://203.0.113.9:8090/setup?token=" + tok,
		"https://me@203.0.113.9:8090/setup?token=" + tok,
		"https://203.0.113.9:8090/other/setup?token=" + tok,
	} {
		if l, err := Parse(bad); err == nil {
			t.Errorf("%q accepted as %+v", bad, l)
		}
		if !Is(bad) {
			t.Errorf("%q is not seen as a link", bad)
		}
	}
	for _, other := range []string{"", code, "uk.example.com", "https://uk.example.com:8090/app"} {
		if Is(other) {
			t.Errorf("%q is seen as a link", other)
		}
	}
}
