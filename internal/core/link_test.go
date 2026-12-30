package core

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/domain"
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
	op.Domain = domain.Sandbox("home.example.org", time.Now(), time.Now().Add(time.Hour))
	for at, named := range map[string]bool{"https://home.example.org": false, "https://HOME.example.org/": false, "https://home.example.org:8090": true,
		"https://203.0.113.5:8090": true, "https://vpn.example.com": false, "https://VPN.example.com/": false, "https://vpn.example.com:8090": true} {
		if link, err := op.LinkOf(at, "token"); err != nil || strings.Contains(link, "#cert=") != named {
			t.Errorf("%s: %s %v", at, link, err)
		}
	}
	if at := op.PublicURL(); at != "https://home.example.org" || op.PasskeyParty().ID != "home.example.org" {
		t.Errorf("the address for everybody: %s", at)
	}
	// Past its end the name is no address any more.
	op.Domain = domain.Sandbox("home.example.org", time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	if link, err := op.LinkOf("https://home.example.org", "token"); err != nil || !strings.Contains(link, "#cert=") || op.PublicURL() != "https://vpn.example.com" {
		t.Errorf("past its end: %s %v %s", link, err, op.PublicURL())
	}
}
