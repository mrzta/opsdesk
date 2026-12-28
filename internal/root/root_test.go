package root

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testCall is a call in an empty folder with a small VPN in it. No program can be run.
func testCall(t *testing.T) *Call {
	t.Helper()
	dir := t.TempDir()
	c := &Call{Helper: Sandbox(dir)}
	for path, text := range map[string]string{
		c.serverConf():     "INTERFACE=wg0\nPORT=51820\nHOST=vpn.example.net\nSUBNET=10.8.0.0/24\nSUBNET6=fd11:5ee::/64\nPROFILE_HOME=/srv/home\n",
		c.clientsFile():    "phone PUB1 1700000000 168296450\nnas PUB2 1700000001 168296451\n",
		c.lockFile():       "",
		c.profile("phone"): "[Interface]\nDNS = 10.8.0.1, home.example\n\n[Peer]\nAllowedIPs = 0.0.0.0/0, ::/0\n",
	} {
		if err := writeNew(path, text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.load(); err != nil {
		t.Fatal(err)
	}
	if err := writeNew(c.wgConf(), "[Interface]\n#[disabled] ### begin nas ###\n#[disabled] ### end nas ###\n", 0o600); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDevices(t *testing.T) {
	c := testCall(t)
	if err := c.cmdList(nil); err != nil {
		t.Fatal(err)
	}
	var got []device
	if err := json.Unmarshal(c.out.Bytes(), &got); err != nil || len(got) != 2 {
		t.Fatal(err, got)
	}
	if want := (device{"phone", "PUB1", 1700000000, "10.8.0.2", "fd11:5ee::a08:2", true}); got[0] != want {
		t.Errorf("%+v", got[0])
	}
	if got[1].Enabled {
		t.Error("nas is off")
	}
	for name, want := range map[string]string{"tv": "no such client", "../x": "invalid client name", "server": "invalid client name", "12": "invalid client name"} {
		if _, err := c.device(name); err == nil || err.Error() != want {
			t.Errorf("%s: %v", name, err)
		}
	}
	if list, err := c.profileList("phone", "Interface", "dns"); err != nil || strings.Join(list, "|") != "10.8.0.1|home.example" {
		t.Error(list, err)
	}
}

func TestSaveServer(t *testing.T) {
	c := testCall(t)
	if _, err := c.saveServer(map[string]string{"HOST": "x\ny"}); err == nil {
		t.Error("a value with a new line was accepted")
	}
	backup, err := c.saveServer(map[string]string{"CLIENT_ALLOWED_IPS": "0.0.0.0/0, ::/0"})
	if err != nil || backup != "server.conf.bak" || c.server["CLIENT_ALLOWED_IPS"] != "0.0.0.0/0, ::/0" || c.server["PORT"] != "51820" {
		t.Error(backup, err, c.server)
	}
	if err := writeNew(c.serverConf(), "INTERFACE=a/b\n", 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do([]string{"list"}, nil); err == nil || !strings.HasPrefix(err.Error(), "bad INTERFACE") {
		t.Error(err)
	}
}

func TestAllOrNothing(t *testing.T) {
	c := testCall(t)
	made := filepath.Join(c.WG, "new")
	broke := errors.New("disk full")
	err := c.allOrNothing([]string{c.wgConf(), made}, func() error {
		return errors.Join(writeNew(c.wgConf(), "gone", 0o644), writeNew(made, "x", 0o644), broke)
	})
	if err == nil || err.Error() != "nothing was changed: disk full" {
		t.Error(err)
	}
	if exists(made) || !strings.HasPrefix(readText(c.wgConf()), "[Interface]") {
		t.Error("the files were not put back")
	}
	if left, _ := filepath.Glob(filepath.Join(c.WG, ".opsdesk*")); len(left) > 0 {
		t.Error(left)
	}
}

func TestSetLine(t *testing.T) {
	text := "[Interface]\nDNS = 1.1.1.1\n\n[Peer]\nEndpoint = a:1\n"
	for _, x := range [][4]string{
		{"Interface", "DNS", "9.9.9.9", "[Interface]\nDNS = 9.9.9.9\n\n[Peer]\nEndpoint = a:1\n"},
		{"Interface", "MTU", "1380", "[Interface]\nDNS = 1.1.1.1\nMTU = 1380\n\n[Peer]\nEndpoint = a:1\n"},
		{"Interface", "DNS", "", "[Interface]\n\n[Peer]\nEndpoint = a:1\n"},
		{"Peer", "endpoint", "b:2", "[Interface]\nDNS = 1.1.1.1\n\n[Peer]\nendpoint = b:2\n"},
		{"Peer", "PersistentKeepalive", "25", text + "PersistentKeepalive = 25\n"},
	} {
		if got := setLine(text, x[0], x[1], x[2]); got != x[3] {
			t.Errorf("%v: %q", x[:3], got)
		}
	}
	const block = "\n### begin phone ###\n[Peer]\n" // it goes when the device goes
	if got := setLine("[Interface]\nAddress = x\n"+block, "Interface", "MTU", "1380"); got != "[Interface]\nAddress = x\nMTU = 1380\n"+block {
		t.Errorf("%q", got)
	}
}

func TestPublic(t *testing.T) {
	for text, want := range map[string]bool{
		"9.9.9.9": true, "192.168.1.1": false, "100.64.1.1": false, "192.0.0.9": true, "198.18.0.1": false, "127.0.0.1": false,
		"2620:fe::fe": true, "fd00::1": false, "::ffff:10.0.0.1": false, "::ffff:9.9.9.9": true, "fe80::1%eth0": false, "2001:db8::1": false,
	} {
		if public(netip.MustParseAddr(text)) != want {
			t.Error(text)
		}
	}
}

func TestZones(t *testing.T) {
	c := testCall(t)
	st := &zoneState{Enabled: true, Zone: "home.example", Extra: []extraZone{{Zone: "a.home.example"}, {Zone: "BAD"}, {Zone: "a.home.example"}}}
	if err := c.saveZone(st); err != nil {
		t.Fatal(err)
	}
	c.refreshZone()
	if got := strings.Join(c.zones(), " "); got != "home.example a.home.example" {
		t.Error(got)
	}
	if got := zoneOf("nas.a.home.example", c.zones()); got != "a.home.example" {
		t.Error(got)
	}
	// Before the domain could be chosen it was only in dnsmasq's configuration.
	_ = os.Remove(c.zoneFile())
	if err := writeNew(filepath.Join(c.dnsDir(), "zone.conf"), "local=/old.example/\n", 0o644); err != nil {
		t.Fatal(err)
	}
	c.refreshZone()
	if err := c.persistZone(); err != nil || c.loadZone().Zone != "old.example" {
		t.Error(err, c.loadZone())
	}
}

func TestCommandLine(t *testing.T) {
	var out, errs bytes.Buffer
	h := Sandbox(t.TempDir())
	if code := h.Main([]string{"list"}, nil, &out, &errs); code != 0 || out.String() != "[]\n" {
		t.Error(code, out.String(), errs.String()) // a new server has no devices yet
	}
	if code := h.Main([]string{"nonsense"}, nil, &out, &errs); code != 1 || !strings.HasPrefix(errs.String(), "usage: ") {
		t.Error(code, errs.String())
	}
}
