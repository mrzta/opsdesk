package root

import (
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

func TestServerValues(t *testing.T) {
	got, err := serverValues(map[string]string{"host": "vpn.example.net", "port": "01820", "mtu": "1380", "keepalive": "0", "allowed": "10.0.0.5/8,::0/0, 9.9.9.9"})
	want := map[string]string{
		"HOST": "vpn.example.net", "PORT": "1820", "MTU": "1380", "KEEPALIVE": "", "CLIENT_ALLOWED_IPS": "10.0.0.0/8, ::/0, 9.9.9.9/32",
	}
	if err != nil || !maps.Equal(got, want) {
		t.Error(got, err)
	}
	for _, bad := range [][3]string{
		{"host", "a;b", "The public address"}, {"host", "", "The public address"}, {"host", "-a", "The public address"},
		{"port", "0", "The port"}, {"port", "70000", "The port"}, {"port", "x", "The port"},
		{"mtu", "1279", "The MTU"}, {"mtu", "9001", "The MTU"}, {"mtu", "", "The MTU"},
		{"keepalive", "x", "Keepalive"}, {"keepalive", "3601", "Keepalive"},
		{"allowed", "", "Full-tunnel"}, {"allowed", "nope", "Full-tunnel"}, {"allowed", "fe80::1%eth0", "Full-tunnel"},
	} {
		if _, err := serverValues(map[string]string{bad[0]: bad[1]}); err == nil || !strings.HasPrefix(err.Error(), bad[2]) {
			t.Error(bad, err)
		}
	}
}

func TestServerSave(t *testing.T) {
	c := testCall(t)
	const peer = "\n[Peer]\nEndpoint = %\nPersistentKeepalive = 25\n"
	profile := func(endpoint string) string {
		return "[Interface]\nMTU = 1300\n" + strings.ReplaceAll(peer, "%", endpoint)
	}
	for path, text := range map[string]string{
		c.profile("phone"): profile("vpn.example.net:51820"), c.profile("nas"): profile("192.168.1.10:51820"),
		c.wgConf(): "[Interface]\nPrivateKey = x\nListenPort = 51820\n\n### begin phone ###\n[Peer]\n### end phone ###\n",
	} {
		if err := writeNew(path, text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.saveServer(map[string]string{"KEEPALIVE": "25", "MTU": "1300"}); err != nil {
		t.Fatal(err)
	}
	if err := c.cmdServerSave([]string{"host=new.example", "port=51999", "mtu=1380", "keepalive="}); err != nil {
		t.Fatal(err)
	}
	if got := c.out.String(); got != `{"ok":true,"profiles_changed":["nas","phone"]}`+"\n" {
		t.Error(got)
	}
	moved := func(endpoint string) string {
		return "[Interface]\nMTU = 1380\n\n[Peer]\nEndpoint = " + endpoint + "\n"
	}
	for path, want := range map[string]string{
		c.profile("phone"): moved("new.example:51999"), c.profile("nas"): moved("192.168.1.10:51999"), // its own address stays
		c.wgConf(): "[Interface]\nPrivateKey = x\nListenPort = 51999\nMTU = 1380\n\n### begin phone ###\n[Peer]\n### end phone ###\n",
	} {
		if got := readText(path); got != want {
			t.Errorf("%s: %q", path, got)
		}
	}
	if c.server["PORT"] != "51999" || c.server["CLIENT_ALLOWED_IPS"] != "" {
		t.Error(c.server)
	}
	if err := c.cmdServerInit([]string{"host=a"}); err == nil || !strings.HasPrefix(err.Error(), "This machine already has") {
		t.Error(err)
	}
	_ = removeFile(c.serverConf())
	_ = c.load()
	if err := c.cmdServerSave(nil); err == nil || err.Error() != "There is no VPN on this server yet" {
		t.Error(err)
	}
}

func TestProposals(t *testing.T) {
	said := "203.0.113.9\n"
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, said) }))
	defer web.Close()
	c := testCall(t)
	c.CheckIP = web.URL
	for own, want := range map[string]string{"": "", "9.9.9.9": "9.9.9.9", "192.168.1.10": "203.0.113.9", "100.64.0.5": "203.0.113.9"} {
		if got := c.publicAddress(own); got != want {
			t.Errorf("%q: %q", own, got)
		}
	}
	said = "<html>"
	if got := c.publicAddress("10.0.0.5"); got != "" {
		t.Error(got)
	}
	most := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/9"), netip.MustParsePrefix("10.128.0.0/10")}
	if p, err := netip.ParsePrefix(pickSubnet(most)); err != nil || p.Bits() != 24 || p.Overlaps(most[0]) || p.Overlaps(most[1]) || !privateNet(p) {
		t.Error(p, err)
	}
	if got := pickSubnet([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}); got != "" {
		t.Error(got)
	}
}

func TestSecretsSeal(t *testing.T) {
	c := testCall(t)
	path := filepath.Join(c.Etc, "cloudflare.token")
	if err := writeNew(path, "# note\nCLOUDFLARE_DNS_API_TOKEN='cf-plain-0123456789'\n", 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := c.cmdSecretsSeal(nil); err != nil {
			t.Fatal(err)
		}
	}
	if got := c.out.String(); got != `{"sealed":["cloudflare.token"]}`+"\n"+`{"sealed":[]}`+"\n" {
		t.Error(got)
	}
	text := readText(path)
	sealed := readKV(path)["CLOUDFLARE_DNS_API_TOKEN"]
	if plain, err := c.unseal(sealed, "cloudflare.token"); err != nil || plain != "cf-plain-0123456789" || !strings.HasPrefix(text, "# note\n") || strings.Contains(text, plain) {
		t.Error(plain, err, text)
	}
}
