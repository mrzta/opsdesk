package config

import (
	"slices"
	"strings"
	"testing"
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
	for _, bad := range []string{"OPSDESK_VPN_BIND=0.0.0.0", "OPSDESK_VPN_BIND=127.0.0.1 ::", "OPSDESK_VPN_BIND=home", "OPSDESK_VPN_AUTH=magic"} {
		if _, err := read(bad); err == nil {
			t.Errorf("%s is accepted", bad)
		}
	}
}
