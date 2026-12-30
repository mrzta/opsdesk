package linux

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdates(t *testing.T) {
	for rev, want := range map[string]bool{"": false, "x1": false, "7": true} {
		if t.Setenv("SNAP_REVISION", rev); strings.Contains(Updates(), "store") != want {
			t.Errorf("%q: %s", rev, Updates())
		}
	}
}

func TestMissing(t *testing.T) {
	tools := t.TempDir()
	t.Setenv("PATH", tools+":"+os.Getenv("PATH"))
	says := func(script string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(tools, "snapctl"), []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const begin = "Ubuntu has to allow this app to make a VPN, once. Open a terminal, type this and press Enter: "
	says("exit 1")
	if got := Missing(); got != "" {
		t.Errorf("not a snap: %q", got)
	}
	t.Setenv("SNAP_INSTANCE_NAME", "opsdesk-vpn")
	for script, want := range map[string]string{
		"exit 0": "",
		"exit 1": begin + "sudo snap connect opsdesk-vpn:network-control && sudo snap connect opsdesk-vpn:firewall-control",
		`[ "$1 $2" = "is-connected network-control" ]`: begin + "sudo snap connect opsdesk-vpn:firewall-control",
		"exit 2": "", // it can not say
	} {
		if says(script); Missing() != want {
			t.Errorf("%s: %q", script, Missing())
		}
	}
}
