package config

import (
	"slices"
	"strings"
	"testing"

	"github.com/mrzta/opsdesk/internal/domain"
)

func TestFromEnv(t *testing.T) {
	read := func(settings ...string) (Config, error) {
		return FromEnv("4.1.0", func(k string) string {
			for _, s := range settings {
				if name, value, _ := strings.Cut(s, "="); name == k {
					return value
				}
			}
			return ""
		})
	}
	c, err := read()
	if err != nil || c.Auth != "password" || c.AppPort != 8090 || c.ServerName == "" || c.Version != "4.1.0" || c.Path("x") == "x" {
		t.Errorf("%+v %v", c, err)
	}
	c, err = read("OPSDESK_VPN_CANONICAL_URL=https://vpn.example.com///", "OPSDESK_VPN_BIND=127.0.0.1 10.8.0.1", "OPSDESK_VPN_PORT=443", "OPSDESK_VPN_AUTH= None ",
		"OPSDESK_TRUSTED_PROXY=10.0.0.9", "OPSDESK_VPN_SERVER_NAME="+strings.Repeat("x", 70))
	if err != nil || c.CanonicalURL != "https://vpn.example.com" || !slices.Equal(c.BindAddresses, []string{"127.0.0.1", "10.8.0.1"}) || c.AppPort != 443 ||
		c.Auth != "none" || len(c.TrustedProxies) != 1 || len(c.ServerName) != 63 {
		t.Errorf("%+v %v", c, err)
	}
	for set, want := range map[string]string{
		"https://Home.Example.com:8090/": "https://home.example.com:8090",
		"https://home.example.com/app":   "",
		"https://home.example.com?x":     "",
		"https://10.0.0.1:8090":          "",
		"https://[::1]:8090":             "",
		"ftp://home.example.com":         "",
		"https://a:b@home.example.com":   "",
		"home.example.com":               "",
	} {
		if c, _ := read("OPSDESK_VPN_CANONICAL_URL=" + set); c.CanonicalURL != want {
			t.Errorf("%s: %s", set, c.CanonicalURL)
		}
	}
	if c, _ := read(); c.Domain != "" || c.Authority != domain.LetsEncrypt || !strings.HasPrefix(c.Authority, "https://") {
		t.Errorf("without a name: %q %q", c.Domain, c.Authority)
	}
	for set, want := range map[string]string{
		"vpn.example.com": "vpn.example.com", " VPN.Example.com. ": "vpn.example.com", "https://vpn.example.com/": "vpn.example.com", "a.xn--p1ai": "a.xn--p1ai",
		"vpn": "", "203.0.113.5": "", "vpn.example.com:8443": "", "https://vpn.example.com/app": "", "-a.example.com": "", "a..example.com": "", "*.example.com": "", "a_b.example.com": "",
		"vpn.example.com other": "", "[::1]": "", strings.Repeat("a", 64) + ".example.com": "", strings.Repeat("a.", 130) + "com": "",
	} { // one that is wrong does not end the VPN
		if c, err := read("OPSDESK_VPN_DOMAIN="+set, "OPSDESK_VPN_ACME=http://ca.example.com"); err != nil || c.Domain != want || c.Authority != domain.LetsEncrypt {
			t.Errorf("%s: %q %q %v", set, c.Domain, c.Authority, err)
		}
	}
	for _, bad := range []string{"OPSDESK_VPN_BIND=0.0.0.0", "OPSDESK_VPN_BIND=127.0.0.1 ::", "OPSDESK_VPN_BIND=home", "OPSDESK_VPN_AUTH=magic"} {
		if _, err := read(bad); err == nil {
			t.Errorf("%s is accepted", bad)
		}
	}
}
