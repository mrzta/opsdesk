package root

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	phoneKey  = "PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPA="
	nasKey    = "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNA="
	freshKey  = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA="
	serverPub = "SSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSA="
	wgText    = "[Interface]\nAddress = 10.8.0.1/24\n### begin phone ###\n[Peer]\nPublicKey = " + phoneKey +
		"\nPresharedKey = OLD\nAllowedIPs = 10.8.0.2/32\n### end phone ###\n" +
		"### begin nas ###\n[Peer]\nPublicKey = " + nasKey + "\nPresharedKey = S\nAllowedIPs = 10.8.0.3/32\n### end nas ###"
	phoneText = "[Interface]\nPrivateKey = SECRET\nAddress = 10.8.0.2/24,fd11:5ee::a08:2/64\nDNS = 10.8.0.1, home.example\n" +
		"MTU = 1380\n\n[Peer]\nPublicKey = " + serverPub + "\nPresharedKey = OLD\nEndpoint = vpn.example.net:51820\n" +
		"AllowedIPs = 0.0.0.0/0, ::0/0\nPersistentKeepalive = 25\n"
)

// deviceCall is testCall with two devices as the helper writes them. WireGuard is down.
func deviceCall(t *testing.T) *Call {
	t.Helper()
	c := testCall(t)
	for path, text := range map[string]string{
		c.wgConf():                 wgText,
		c.clientsFile():            "phone " + phoneKey + " 1700000000 168296450\nnas " + nasKey + " 1700000001 168296451",
		c.profile("phone"):         phoneText,
		c.keyFile("server", "pub"): serverPub + "\n",
		c.keyFile("phone", "priv"): "SECRET\n",
		c.lockFile():               "",
	} {
		if err := writeNew(path, text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// ask runs a command and says what it refused.
func ask(t *testing.T, c *Call, argv ...string) (answer map[string]any, refused string) {
	t.Helper()
	out, err := c.Do(argv, nil)
	if err != nil {
		return nil, err.Error()
	}
	if err := json.Unmarshal(out, &answer); err != nil {
		t.Fatalf("%v: %v in %q", argv, err, out)
	}
	return answer, ""
}

func TestProfiles(t *testing.T) {
	c := deviceCall(t)
	t.Setenv("OPSDESK_VPN_SPLIT_ENDPOINT", "192.168.1.10:51820")
	defaults, err := c.profileDefaults()
	if err != nil || defaults["vpn_subnet"] != "10.8.0.0/24" || defaults["full_endpoint"] != "vpn.example.net:51820" {
		t.Fatal(defaults, err)
	}
	head := "[Interface]\nPrivateKey = PRIV\nAddress = 10.8.0.4/24,fd11:5ee::a08:4/64\n"
	peer := "\n[Peer]\nPublicKey = SERVER\nPresharedKey = PSK\n"
	c.server["DNS2"], c.server["MTU"] = "9.9.9.9", "1420"
	for tunnel, want := range map[string]string{
		"full":  head + "DNS = 9.9.9.9\n" + peer + "Endpoint = vpn.example.net:51820\nAllowedIPs = 0.0.0.0/0, ::0/0\n",
		"split": head + peer + "Endpoint = 192.168.1.10:51820\nAllowedIPs = 10.8.0.0/24\nPersistentKeepalive = 25\n",
	} {
		if got, err := c.newProfile(tunnel, defaults, "PRIV", "PSK", "SERVER", netip.MustParseAddr("10.8.0.4")); err != nil || got != want {
			t.Errorf("%s: %v\n%s", tunnel, err, got)
		}
	}
	for name, bad := range map[string][2]string{
		"ALLOWED":   {"10.8.0.0/24; rm -rf /", "bad split AllowedIPs setting"},
		"ENDPOINT":  {"192.168.1.10", "bad split Endpoint; set OPSDESK_VPN_SPLIT_ENDPOINT in the container environment"},
		"KEEPALIVE": {"-1", "bad OPSDESK_VPN_SPLIT_KEEPALIVE"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("OPSDESK_VPN_SPLIT_"+name, bad[0])
			if _, why := ask(t, c, "info"); why != bad[1] {
				t.Error(why)
			}
		})
	}
}

func TestFreeAddress(t *testing.T) {
	c := deviceCall(t)
	all, conf, _, err := c.lists()
	if err != nil {
		t.Fatal(err)
	}
	conf += "\n#[disabled] AllowedIPs = 10.8.0.4/32, fd11:5ee::a08:4/128"
	for subnet, want := range map[string]string{
		"10.8.0.0/24": "10.8.0.6", "10.8.0.0/29": "10.8.0.6", "10.9.0.0/30": "10.9.0.2",
		"10.8.0.0/30": "no free address left in 10.8.0.0/30", "": "the VPN subnet is not configured",
	} {
		c.server["SUBNET"] = subnet
		ip, err := c.freeAddress(conf, all, map[string]newKey{"nas": {IP: "10.8.0.5"}})
		if err != nil && err.Error() != want || err == nil && ip.String() != want {
			t.Errorf("%s: %v %v", subnet, ip, err)
		}
	}
}

func TestAddRefusals(t *testing.T) {
	c := deviceCall(t)
	if err := c.saveNet(&netState{Links: map[string]*link{"berlin": {Slot: 1}}}); err != nil {
		t.Fatal(err)
	}
	for _, x := range [][3]string{
		{"../x", "full", "invalid client name"}, {"map", "full", "map is the name of a page under Devices: choose another"},
		{"tv", "half", "profile must be full or split"}, {"phone", "full", "client already exists"},
		{"berlin", "full", "an exit node already has that name"},
		{"tv", "split", "bad split Endpoint; set OPSDESK_VPN_SPLIT_ENDPOINT in the container environment"},
		{"tv", "full", "nothing was changed: wg genkey failed: wg is not installed"},
	} {
		if _, why := ask(t, c, "add", x[0], x[1]); why != x[2] {
			t.Errorf("%v: %s", x, why)
		}
	}
	if readText(c.wgConf()) != wgText || exists(c.profile("tv")) || exists(c.keyFile("tv", "priv")) {
		t.Error("something of the device stayed")
	}
}

// A device that made its own key: here is only the public half, from the start or from when it is handed in.
func TestTheDevicesOwnKey(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs a shell")
	}
	c := deviceCall(t)
	if _, why := ask(t, c, "client-key", "phone", freshKey); why != "nothing was changed: wg genpsk failed: wg is not installed" {
		t.Error(why)
	}
	const madeKey, secret = "MADEMADEMADEMADEMADEMADEMADEMADEMADEMADEMAA=", "PSKPSKPSKPSKPSKPSKPSKPSKPSKPSKPSKPSKPSKPSKA="
	script := "#!/bin/sh\ncase \"$1\" in genpsk) echo " + secret + " ;; genkey|pubkey) echo " + madeKey + "; echo \"$1\" >> " + filepath.Join(c.WG, "made") + " ;; *) exit 1 ;; esac\n"
	if err := writeNew(filepath.Join(c.Tools[0], "wg"), script, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{
		{"that is not a WireGuard public key", "add", "tv", "full", "x"}, {"that is not a WireGuard public key", "add", "tv", "full", ""},
		{"that is not a WireGuard public key", "add", "tv", "full", freshKey, "more"}, {"that key is already in use", "add", "tv", "full", phoneKey},
		{"that key is already in use", "add", "tv", "full", serverPub}, {"that key is already in use", "client-key", "phone", nasKey},
		{"that key is already in use", "client-key", "phone", serverPub}, {"that is not a WireGuard public key", "client-key", "phone"},
		{"no such client", "client-key", "tv", freshKey},
	} {
		if _, why := ask(t, c, bad[1:]...); why != bad[0] {
			t.Errorf("%v: %s", bad, why)
		}
	}
	if readText(c.wgConf()) != wgText {
		t.Fatal("a refused key changed something")
	}

	if _, why := ask(t, c, "add", "tv", "full", freshKey); why != "" {
		t.Fatal(why)
	}
	profile := readText(c.profile("tv"))
	if strings.Contains(profile, "PrivateKey") || !strings.HasPrefix(profile, "[Interface]\nAddress = ") || !strings.Contains(profile, "PresharedKey = "+secret) {
		t.Error(profile)
	}
	if d, err := c.device("tv"); err != nil || d.Pubkey != freshKey || exists(c.keyFile("tv", "priv")) || exists(filepath.Join(c.WG, "made")) {
		t.Error("the server made or kept a private key", d, err)
	}

	// One whose key was made here, as every app before this one had it. The next one waits beside it.
	const next, other = "NEXTNEXTNEXTNEXTNEXTNEXTNEXTNEXTNEXTNEXTNEA=", "THERTHERTHERTHERTHERTHERTHERTHERTHERTHERTHA="
	before, was := readText(c.wgConf()), readText(c.profile("phone"))
	hands := filepath.Join(c.WG, "hands")
	script = strings.Replace(script, "*) exit 1", "show) [ \"$3\" = latest-handshakes ] && /bin/cat "+hands+" ;; *) exit 1", 1)
	if err := writeNew(filepath.Join(c.Tools[0], "wg"), script, 0o755); err != nil {
		t.Fatal(err)
	}
	handIn := func(name, key string) string {
		t.Helper()
		out, err := c.Do([]string{"client-key", name, key}, nil)
		if text := string(out); err != nil || strings.Contains(text, "PrivateKey") || !strings.Contains(text, "PresharedKey = "+secret) || !strings.Contains(text, "Address = ") {
			t.Fatalf("%q %v", out, err)
		}
		return string(out)
	}
	handIn("phone", other) // its answer was lost, and they try again
	given := handIn("phone", next)
	waits := "[Peer]\nPublicKey = " + next + "\nPresharedKey = " + secret + "\n"
	if got := c.withNextKeys(before); got != before+"\n"+waits && got != strings.TrimRight(before, "\n")+"\n\n"+waits {
		t.Error(got)
	}
	if readText(c.wgConf()) != before || readText(c.profile("phone")) != was || !exists(c.keyFile("phone", "priv")) {
		t.Error("the old key ended before the new one was used")
	}
	for name, key := range map[string]string{"nas": next, "tv": next, "phone": phoneKey} {
		if _, why := ask(t, c, "client-key", name, key); name == "nas" && why != "nas is switched off" && why != "that key is already in use" || name != "nas" && why != "that key is already in use" {
			t.Errorf("%s: %s", name, why)
		}
	}
	look := func(seen string) {
		t.Helper()
		if err := writeNew(hands, seen, 0o600); err != nil {
			t.Fatal(err)
		}
		if wait, err := c.lookAtNextKeys(); err != nil || wait != 0 {
			t.Error(wait, err)
		}
	}
	look(phoneKey + "\t1790000000\n" + next + "\t0\n")
	look(other + "\t1790000000\n" + next + "\t0\n") // the one that does not count any more
	if readText(c.wgConf()) != before {
		t.Error("the new key took over without having connected")
	}
	// WireGuard was started by something else, which reads only its own file.
	if err := writeNew(hands, phoneKey+"\t0\n", 0o600); err != nil {
		t.Fatal(err)
	}
	if wait, err := c.lookAtNextKeys(); err == nil || wait != time.Minute || !strings.Contains(err.Error(), "does not take the key") {
		t.Error("a key that WireGuard does not know:", wait, err)
	}
	if err := os.Rename(hands, hands+".gone"); err != nil {
		t.Fatal(err)
	}
	if wait, err := c.lookAtNextKeys(); err != nil || wait != 0 {
		t.Error("WireGuard is not there:", wait, err)
	}
	if d, _ := c.device("phone"); c.was(d) != nil {
		t.Error("it had no key before")
	}
	look(phoneKey + "\t1790000000\n" + next + "\t1790000001\n")
	conf := readText(c.wgConf())
	if d, err := c.device("phone"); err != nil || d.Pubkey != next || !d.Enabled || d.IP != "10.8.0.2" || strings.Contains(conf, phoneKey) || !strings.Contains(conf, next) {
		t.Error(d, err, conf)
	}
	if readText(c.profile("phone")) != given || exists(c.keyFile("phone", "priv")) || exists(filepath.Join(c.WG, "made")) || len(c.nextKeys()) != 0 || c.withNextKeys(conf) != conf {
		t.Error("something of the old key is still there, or the new one still waits")
	}

	if all, err := c.withWas(); err != nil || all[0].Name != "phone" || all[0].Was != phoneKey || all[1].Was != "" {
		t.Error("nobody hears that it is the same device:", all, err)
	}

	// A key that waits counts no more when the device is switched off, removed, or got another key in another way, and after a month.
	for why, end := range map[string]func(k *nextKey){
		"a month": func(k *nextKey) { k.At -= nextKeyDays*24*3600 + 1 }, "another key": func(k *nextKey) { k.Old = phoneKey },
	} {
		handIn("phone", other)
		keys := c.nextKeys()
		k := keys["phone"]
		end(&k)
		keys["phone"] = k
		if err := c.saveNextKeys(keys); err != nil || len(c.nextKeys()) != 0 {
			t.Error(why, err)
		}
		if err := c.endNextKeys(); err != nil || readText(c.nextKeysFile()) != "{}\n" {
			t.Error(why, err, readText(c.nextKeysFile()))
		}
	}
	handIn("phone", other)
	if _, why := ask(t, c, "off", "phone"); why != "" || len(c.nextKeys()) != 0 {
		t.Fatal(why)
	}
	look(other + "\t1790000000\n")
	if d, _ := c.device("phone"); d.Pubkey != next {
		t.Error("a device that is switched off changed its key")
	}
	if _, why := ask(t, c, "client-key", "phone", phoneKey); why != "phone is switched off" {
		t.Error(why)
	}
	if _, why := ask(t, c, "on", "phone"); why != "" || len(c.nextKeys()) != 0 || strings.Contains(readText(c.nextKeysFile()), other) {
		t.Error("a key from before it was switched off waits again", why)
	}

	// Each change is known, up to a limit. A device that gets the name later has none of it.
	want := []string{next, phoneKey}
	for i := range wasMost + 3 {
		key := strings.Repeat(string(rune('a'+i)), 42) + "A="
		handIn("phone", key)
		look(key + "\t1790000000\n")
		if d, _ := c.device("phone"); d.Pubkey != key || !slices.Equal(c.was(d), want[:min(len(want), wasMost-1)]) {
			t.Fatal(i, d, c.was(d))
		}
		want = append([]string{key}, want...)
	}
	handIn("phone", other)
	was = readText(c.keyFile("phone", "was"))
	if _, why := ask(t, c, "remove", "phone"); why != "" || exists(c.keyFile("phone", "was")) || strings.Contains(readText(c.nextKeysFile()), other) {
		t.Error("something of it is left", why)
	}
	if err := writeNew(c.keyFile("phone", "was"), was, 0o600); err != nil {
		t.Fatal(err)
	}
	if d := (device{Name: "phone", Pubkey: phoneKey}); c.was(d) != nil {
		t.Error("another device has the keys of the one that had its name")
	}
	if _, why := ask(t, c, "add", "phone", "full"); why != "" || exists(c.keyFile("phone", "was")) {
		t.Error(why)
	}
	// The one without a key of its own still gets one here.
	if _, why := ask(t, c, "add", "printer", "full"); why != "" || !strings.HasPrefix(readText(c.profile("printer")), "[Interface]\nPrivateKey = "+madeKey+"\n") {
		t.Error(why, readText(c.profile("printer")))
	}
}

func TestTurnAndRemove(t *testing.T) {
	c := deviceCall(t)
	if _, why := ask(t, c, "off", "phone"); why != "" {
		t.Fatal(why)
	}
	off := readText(c.wgConf())
	if !strings.Contains(off, "\n#[disabled] ### begin phone ###\n#[disabled] [Peer]\n") || !strings.Contains(off, "\n### begin nas ###") {
		t.Error(off)
	}
	if _, why := ask(t, c, "client-key-prepare", "phone", freshKey); why != "phone is switched off" {
		t.Error(why)
	}
	if _, why := ask(t, c, "on", "phone"); why != "" || readText(c.wgConf()) != wgText {
		t.Error(why, readText(c.wgConf()))
	}

	// Its exit goes with it. Another device's choice of it stays, and blocks that one.
	st := &netState{
		Links: map[string]*link{"phone": {Slot: 1, Pub: "x"}, "berlin": {Slot: 2, Pub: "y"}},
		Exits: map[string]string{"phone": "berlin", "nas": "phone"}, ExitHome: []string{"nas", "phone"},
	}
	if err := c.saveNet(st); err != nil {
		t.Fatal(err)
	}
	if _, why := ask(t, c, "remove", "phone"); !strings.HasPrefix(why, "iptables ") { // there is none here
		t.Fatal(why)
	}
	st = c.loadNet()
	if len(st.Links) != 1 || len(st.Exits) != 1 || st.Exits["nas"] != "phone" || strings.Join(st.ExitHome, " ") != "nas" {
		t.Errorf("%+v", st)
	}
	if left, _ := filepath.Glob(filepath.Join(c.WG, "*", "phone*")); len(left) > 0 || strings.Contains(readText(c.wgConf()), "phone") {
		t.Error(left, readText(c.wgConf()))
	}
	if _, why := ask(t, c, "conf", "phone"); why != "no such client" {
		t.Error(why)
	}
}

func TestClientSettings(t *testing.T) {
	got, why := ask(t, deviceCall(t), "client-settings", "phone")
	text, _ := json.Marshal(got)
	want := `{"addresses":["10.8.0.2/24","fd11:5ee::a08:2/64"],"allowed":["0.0.0.0/0","::/0"],"dns":["10.8.0.1"],"keepalive":25,` +
		`"mtu":1380,"server":{"endpoint":"vpn.example.net:51820","public_key":"` + serverPub + `"}}`
	if string(text) != want {
		t.Error(why, string(text))
	}
}

// The device's own key: confirmed only from the spare address, else gone in time.
func TestNewKeys(t *testing.T) {
	c := deviceCall(t)
	for _, bad := range [][3]string{
		{"phone", "P", "that is not a WireGuard public key"}, {"phone", strings.Repeat("F", 43) + "=", "that is not a WireGuard public key"},
		{"tv", freshKey, "no such client"}, {"nas", serverPub, "that key is already in use"}, {"nas", phoneKey, "that key is already in use"},
		{"phone", freshKey, "nothing was changed: wg genpsk failed: wg is not installed"},
	} {
		if bad[0] == "nas" {
			_ = writeNew(c.profile("nas"), phoneText, 0o600)
		}
		if _, why := ask(t, c, "client-key-prepare", bad[0], bad[1]); why != bad[2] {
			t.Errorf("%v: %s", bad, why)
		}
	}
	if exists(c.newKeysFile()) {
		t.Error("a refused key was kept")
	}

	try := func(until int64) {
		t.Helper()
		if err := c.saveNewKeys(map[string]newKey{"phone": {freshKey, "NEW", "10.8.0.4", until, phoneKey}}); err != nil {
			t.Fatal(err)
		}
	}
	try(time.Now().Unix() - 1)
	if _, why := ask(t, c, "client-key-confirm", "phone", freshKey, "10.8.0.4"); why != "that key is not waiting; start again" {
		t.Error(why)
	}
	if c.withNewKeys(wgText) != wgText {
		t.Error("a key that ended still works")
	}
	if err := c.endNewKeys(); err != nil || readText(c.newKeysFile()) != "{}\n" {
		t.Error(err, readText(c.newKeysFile()))
	}

	try(time.Now().Unix() + 60)
	peer := "[Peer]\nPublicKey = " + freshKey + "\nPresharedKey = NEW\n"
	if got := c.withNewKeys(wgText); got != wgText+"\n\n"+peer+"AllowedIPs = 10.8.0.4/32\n" {
		t.Error(got)
	}
	if err := c.endNewKeys(); err != nil || len(c.newKeys()) != 1 {
		t.Error("a key ended too early", err)
	}
	if _, why := ask(t, c, "client-key-prepare", "nas", freshKey); why != "that key is already in use" {
		t.Error(why)
	}
	for _, bad := range [][4]string{
		{"phone", freshKey, "10.8.0.2", "the confirmation did not come through the new connection"},
		{"phone", nasKey, "10.8.0.4", "that key is not waiting; start again"},
		{"nas", freshKey, "10.8.0.4", "that key is not waiting; start again"},
	} {
		if _, why := ask(t, c, "client-key-confirm", bad[0], bad[1], bad[2]); why != bad[3] {
			t.Errorf("%v: %s", bad, why)
		}
	}
	for range 2 { // the second time the first answer was lost
		if got, why := ask(t, c, "client-key-confirm", "phone", freshKey, "10.8.0.4"); got["old"] != phoneKey {
			t.Fatal(got, why)
		}
	}
	conf := readText(c.wgConf())
	if strings.Contains(conf, phoneKey) || !strings.Contains(c.withNewKeys(conf), peer+"AllowedIPs = 10.8.0.2/32, 10.8.0.4/32\n### end phone") {
		t.Error(c.withNewKeys(conf))
	}
	if d, err := c.device("phone"); err != nil || d.Pubkey != freshKey {
		t.Error(d, err)
	}
	if text := readText(c.profile("phone")); strings.Contains(text, "PrivateKey") || !strings.Contains(text, "PresharedKey = NEW") {
		t.Error(text)
	}
	if exists(c.keyFile("phone", "priv")) || readText(c.keyFile("phone", "pub")) != freshKey+"\n" {
		t.Error("the old key is still there")
	}
}

func TestStatus(t *testing.T) {
	c := deviceCall(t)
	if err := writeNew(c.sinceFile(), "Mon 2026-12-14 09:41:03 UTC\n", 0o644); err != nil {
		t.Fatal(err)
	}
	st, why := ask(t, c, "status")
	if st["interface"] != "down" || st["active"] != "inactive" || st["port"] != nil || st["configured_port"] != 51820.0 ||
		st["since"] != 1797241263.0 || st["expected_peers"] != 2.0 || st["unit"] != "wg-quick@wg0" {
		t.Error(st, why)
	}
	if err := c.restartWireGuard(); err == nil || err.Error() != "restart failed: wg-quick is not installed" {
		t.Error(err)
	}
	if why := c.missing(nil); why != "the wg0 interface did not come back" {
		t.Error(why)
	}
}
