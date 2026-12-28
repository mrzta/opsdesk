package ui

import (
	"net"
	"testing"
)

func TestFirstOf(t *testing.T) {
	for own, want := range map[string]string{
		"10.59.171.3/24":  "10.59.171.1",
		"10.8.0.7/32":     "10.8.0.1",
		"172.20.5.9/16":   "172.20.0.1",
		"10.8.0.1/24":     "", // this PC is the server
		"203.0.113.9/24":  "", // not inside a VPN
		"fd00::3/64":      "",
		"169.254.10.2/16": "",
	} {
		ip, n, err := net.ParseCIDR(own)
		if err != nil {
			t.Fatal(err)
		}
		if got := firstOf([]net.Addr{&net.IPNet{IP: ip, Mask: n.Mask}}); got != want {
			t.Errorf("%s: %q, want %q", own, got, want)
		}
	}
}
