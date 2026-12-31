package wire

import "testing"

func TestHostsLine(t *testing.T) {
	for _, c := range []struct{ name, self, want string }{
		{"lenovo.home", "pc", "10.8.0.2 lenovo.home lenovo"},
		{"nas.int.example.com", "pc", "10.8.0.2 nas.int.example.com nas"},
		{"pc.home", "pc", "10.8.0.2 pc.home"},               // this PC is itself
		{"localhost.home", "pc", "10.8.0.2 localhost.home"}, // and so is localhost
		{"alone", "pc", "10.8.0.2 alone"},
		{"bad_word.home", "pc", "10.8.0.2 bad_word.home"},
	} {
		if got := HostsLine("10.8.0.2", c.name, c.self); got != c.want {
			t.Errorf("%s: %q", c.name, got)
		}
	}
	if Self("PC.lan") != "pc" || Self("") != "" {
		t.Error(Self("PC.lan"))
	}
}
