package address

import (
	"strings"
	"testing"

	"wintray/brand"
)

func TestParse(t *testing.T) {
	good := map[string]string{
		"https://opsdesk.example.com":                     "https://opsdesk.example.com",
		"https://OpsDesk.Example.com/":                    "https://opsdesk.example.com",
		"HTTPS://opsdesk.example.com":                     "https://opsdesk.example.com",
		"opsdesk.example.com":                             "https://opsdesk.example.com",
		"  opsdesk.example.com:8090  ":                    "https://opsdesk.example.com:8090",
		"https://opsdesk.example.com:8090/":               "https://opsdesk.example.com:8090",
		"https://opsdesk.example.com:443":                 "https://opsdesk.example.com",
		"https://opsdesk.example.com:8090/app/devices/uk": "https://opsdesk.example.com:8090",
		"https://opsdesk.example.com:8090/app":            "https://opsdesk.example.com:8090",
		"https://192.168.1.5:8090/app/devices":            "https://192.168.1.5:8090",
		"https://[2001:db8::1]:8090":                      "https://[2001:db8::1]:8090",
		"https://opsdesk.example.com:08090":               "https://opsdesk.example.com:8090",
	}
	for input, want := range good {
		got, err := Parse(input)
		if err != nil || got != want {
			t.Errorf("Parse(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	bad := []string{
		"", "   ", "http://opsdesk.example.com", "ftp://opsdesk.example.com",
		"https://", "https:///path", "https://user@opsdesk.example.com",
		"https://user:pass@opsdesk.example.com:8090",
		"https://opsdesk.example.com/?x=1", "https://opsdesk.example.com?",
		"https://opsdesk.example.com/#frag", "https://opsdesk.example.com#",
		"https://opsdesk.example.com/settings", "https://opsdesk.example.com:0",
		"https://opsdesk.example.com:99999", "https://opsdesk.example.com:abc",
		"https://bad host:8090", "https://-bad.example.com", "https://a..b",
		"javascript:alert(1)",
	}
	for _, input := range bad {
		if got, err := Parse(input); err == nil {
			t.Errorf("Parse(%q) accepted as %q", input, got)
		}
	}
	if _, err := Parse(""); err == nil || !strings.Contains(err.Error(), brand.This.Name) {
		t.Errorf("empty address error = %v, want the brand name", err)
	}
}
