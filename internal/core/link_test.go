package core

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A link names the server's own certificate, but not at the address where another one answers: the apps would refuse that server.
func TestLinkNamesTheCertificateThatAnswers(t *testing.T) {
	op, _ := reachWorld(t)
	op.Config.CanonicalURL = "https://vpn.example.com"
	file := op.Config.TLSCertFile()
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}), 0o600); err != nil {
		t.Fatal(err)
	}
	for at, named := range map[string]bool{"https://203.0.113.5:8090": true, "https://vpn.example.com": false, "https://VPN.example.com/": false, "https://vpn.example.com:8090": true} {
		if link, err := op.LinkOf(at, "token"); err != nil || strings.Contains(link, "#cert=") != named {
			t.Errorf("%s: %s %v", at, link, err)
		}
	}
}
