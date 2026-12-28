package server

import "testing"

func TestCanonicalAddress(t *testing.T) {
	for in, want := range map[string]string{
		"https://Home.Example.com:8090/": "https://home.example.com:8090",
		"https://home.example.com/app":   "",
		"https://10.0.0.1:8090":          "",
		"ftp://home.example.com":         "",
		"https://a:b@home.example.com":   "",
		"":                               "",
	} {
		if got := normalizeCanonical(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got := zoneHost("Home", "int.example.com."); got != "home.int.example.com" {
		t.Error(got)
	}
	cert := map[string]any{"present": true, "not_after_epoch": 200.0, "sans": "DNS:*.int.example.com"}
	if !certCovers(cert, "home.int.example.com", "int.example.com", 100) {
		t.Error("a wildcard covers the name")
	}
	if certCovers(cert, "home.int.example.com", "int.example.com", 300) || certCovers(cert, "home.other.com", "other.com", 100) {
		t.Error("an old certificate, or one for another zone, covers nothing")
	}
}
