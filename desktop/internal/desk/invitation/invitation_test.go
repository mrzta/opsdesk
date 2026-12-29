package invitation

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for link, want := range map[string][2]string{
		"opsdesk://join?name=anna&server=203.0.113.5":                          {"203.0.113.5", "anna"}, // as the server's own test has it
		"opsdesk://join?name=anna&server=vpn.example.com%3A9443":               {"vpn.example.com:9443", "anna"},
		" OPSDESK://join/?server=https%3A%2F%2FVPN.example.com&name=a.b-c_1\n": {"vpn.example.com", "a.b-c_1"},
		"opsdesk://join?name=anna&server=%5B2001%3Adb8%3A%3A1%5D":              {"[2001:db8::1]", "anna"},
	} {
		if server, name, err := Parse(link); err != nil || server != want[0] || name != want[1] {
			t.Errorf("%q: %q %q %v", link, server, name, err)
		}
	}
	for _, link := range []string{
		"", "opsdesk:", "opsdesk://join", "https://join?server=a.example&name=anna", "opsdesk://connect?server=a.example&name=anna",
		"opsdesk://join?server=a.example", "opsdesk://join?name=anna", "opsdesk://join?server=&name=anna", "opsdesk://join?server=a.example&name=",
		"opsdesk://join?server=a.example&name=anna&password=x", "opsdesk://join?server=a.example&server=b.example&name=anna",
		"opsdesk://join?server=http%3A%2F%2Fa.example&name=anna", "opsdesk://join?server=x%40a.example&name=anna", "opsdesk://join?server=a.example%0Ab&name=anna",
		"opsdesk://join?server=a.example%2Fx&name=anna", "opsdesk://join?server=a.example&name=an%0Ana", "opsdesk://join?server=a.example&name=%3Cb%3E",
		"opsdesk://x@join?server=a.example&name=anna", "opsdesk://join/x?server=a.example&name=anna", "opsdesk://join?server=a.example&name=anna#x",
		"opsdesk://join?server=a.example&name=" + strings.Repeat("a", 33), "opsdesk://join?server=" + strings.Repeat("a", 600) + "&name=anna",
	} {
		if server, name, err := Parse(link); err == nil {
			t.Errorf("%q was taken: %q %q", link, server, name)
		}
	}
}
