package connectfrom

import "testing"

func TestEndpointHost(t *testing.T) {
	cases := map[string]string{
		"1.2.3.4:51820":     "1.2.3.4",
		"[2001:db8::1]:123": "2001:db8::1",
		"192.168.1.5":       "192.168.1.5",
		"":                  "",
	}
	for in, want := range cases {
		if got := EndpointHost(in); got != want {
			t.Fatalf("EndpointHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLabelsForHosts(t *testing.T) {
	hosts := []string{
		"203.0.113.10", "203.0.113.10",
		"198.51.100.5",
		"192.0.2.1",
		"192.168.1.2",
		"2001:db8::1",
	}
	got := LabelsForHosts(hosts)
	if got["203.0.113.10"] != "Home" {
		t.Fatalf("most common public host = %q, want Home", got["203.0.113.10"])
	}
	if got["192.0.2.1"] != "Office" {
		t.Fatalf("second public host (sorted IP) = %q, want Office", got["192.0.2.1"])
	}
	if got["198.51.100.5"] != "Network 3" {
		t.Fatalf("third public host = %q, want Network 3", got["198.51.100.5"])
	}
	if got["192.168.1.2"] != "Local network" {
		t.Fatalf("local host = %q, want Local network", got["192.168.1.2"])
	}
	if got["2001:db8::1"] != "Mobile network" {
		t.Fatalf("v6 host = %q, want Mobile network", got["2001:db8::1"])
	}
}
