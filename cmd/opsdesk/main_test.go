package main

import "testing"

func TestValidateFakeLoopbackBind(t *testing.T) {
	cases := []struct {
		name    string
		addrs   []string
		wantErr bool
	}{
		{"ipv4 loopback", []string{"127.0.0.1"}, false},
		{"ipv6 loopback", []string{"::1"}, false},
		{"both loopbacks", []string{"127.0.0.1", "::1"}, false},
		{"unspecified", []string{"0.0.0.0"}, true},
		{"vpn address", []string{"10.8.0.1"}, true},
		{"mix loopback and vpn", []string{"127.0.0.1", "10.8.0.1"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateFakeLoopbackBind(tc.addrs)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateFakeLoopbackBind(%v) err=%v wantErr=%v", tc.addrs, err, tc.wantErr)
			}
		})
	}
}
