package core

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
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

// What a visitor says about where they are goes into no link, unless it is an address of this server.
func TestALinkGoesToThisServer(t *testing.T) {
	h := &waysHelper{namesHelper: namesHelper{own: map[string]string{}}, endpoint: "Home.example.net:51820"}
	op := NewOpContext(config.Config{State: t.TempDir(), AppPort: 8090, BindAddresses: []string{"192.168.1.5", "2001:db8::5"}}, h)
	t.Setenv("OPSDESK_VPN_ADDRESSES", "198.51.100.7")
	is := func(asked, want string) {
		t.Helper()
		if got := op.PageAt(t.Context(), asked); got != want {
			t.Errorf("%q: %q, not %q", asked, got, want)
		}
	}
	for asked, want := range map[string]string{
		"home.example.net:8090": "https://home.example.net:8090", "HOME.example.net": "https://home.example.net", "192.168.1.5:8090": "https://192.168.1.5:8090",
		"[2001:DB8::5]:8090": "https://[2001:db8::5]:8090", "198.51.100.7:443": "https://198.51.100.7",
		"evil.example": "https://home.example.net:8090", "evil.example:9000": "https://home.example.net:9000", "127.0.0.1:8090": "https://home.example.net:8090",
		"home.example.net:8090/x@evil.example": "https://home.example.net:8090", "home.example.net.evil.example:8090": "https://home.example.net:8090", "": "https://home.example.net:8090",
	} {
		is(asked, want)
	}
	op.Config.CanonicalURL = "https://vpn.example.com"
	is("opsdesk:8090", "https://vpn.example.com")
	is("vpn.example.com", "https://vpn.example.com")
	is("192.168.1.5:8090", "https://192.168.1.5:8090")
	op.Config.CanonicalURL, h.endpoint = "", ""
	is("evil.example:8090", "")
}
