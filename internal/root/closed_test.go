package root

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// What a switch says is off is off, also in a network of its own, where nothing else says no.
func TestSwitchesThatAreOffAreOff(t *testing.T) {
	t.Setenv("OPSDESK_HOST_IP", "192.168.1.10/24")
	c, k := directCall(t)
	ways := map[string]packet{
		"another device":      {from: nasIP, to: phoneIP, out: "wg0", port: "445"},
		"the server's LAN":    {from: nasIP, to: "192.168.1.20", out: "eth0", port: "445"},
		"the hosting company": {from: nasIP, to: "169.254.169.254", out: "eth0", port: "80"},
		"the internet":        {from: nasIP, to: "192.0.2.1", out: "eth0", port: "443"},
	}
	for line, open := range map[string][]string{
		"net-apply c2c=off lan=off":                          {"the internet"},
		"net-apply c2c=on lan=off":                           {"another device", "the internet"},
		"net-apply c2c=off lan=on lan_subnet=192.168.1.0/24": {"the hosting company", "the internet", "the server's LAN"},
	} {
		k.must(t, c, line)
		for what, p := range ways {
			if got := k.through("filter FORWARD", p); (got == "ACCEPT") != slices.Contains(open, what) {
				t.Errorf("%s: %s: %q", line, what, got)
			}
		}
		fwd := k.chains["filter "+fwdChain]
		if page := "-s 10.8.0.0/24 -i wg0 -o eth0 -d 192.168.1.10/32 -p tcp --dport 8090 -j ACCEPT"; !slices.Contains(fwd, page) {
			t.Errorf("%s: the page at the server's own address is closed: %v", line, fwd)
		}
	}
}

// A PC tries its new key on a spare address. With an exit chosen, that address goes out nowhere either.
func TestANewKeyNeverLeavesHere(t *testing.T) {
	const spare = "10.8.0.4"
	c, k := directCall(t)
	k.must(t, c, "exit-set phone uk")
	if err := c.saveNewKeys(map[string]newKey{"phone": {Pub: pubKey, PSK: pubKey, IP: spare, Until: 99999999999, Old: "PUB1"}}); err != nil {
		t.Fatal(err)
	}
	k.must(t, c, "net-apply")
	if got := k.leaks(spare); len(got) > 0 {
		t.Error(got)
	}
	if err := c.saveNewKeys(nil); err != nil { // the next device with this address is another one
		t.Fatal(err)
	}
	k.must(t, c, "net-apply")
	if got := k.leaks(spare); len(got) != 3 {
		t.Error("the address stays closed:", got)
	}
}

// restored puts a backup back on a new server, and gives the answer and what left meanwhile and afterwards.
func restored(t *testing.T, files map[string]string) (c *Call, k *kernel, notes []string, ran []string) {
	t.Helper()
	c, k = directCall(t)
	if err := os.MkdirAll(c.State, 0o700); err != nil {
		t.Fatal(err)
	}
	inner, up := c.Stand, true
	c.Stand = func(stdin string, argv []string) result {
		r, line := inner(stdin, argv), strings.Join(argv, " ")
		switch {
		case argv[0] == "wg-quick":
			up, ran = argv[1] == "up", append(ran, line)
		case line == "wg show wg0 dump" && !up:
			return result{code: 1}
		case line == "wg show wg0 dump":
			return result{out: "k\tk\t51820\toff\nPUB1\tx\t1.2.3.4:5\t10.8.0.2/32\t0\t0\t0\t0\n"}
		}
		return r
	}
	all := map[string]string{
		"wireguard/configs/clients.txt": "phone PUB1 1700000000 168296450\n", "wireguard/wg0.conf": "[Interface]\n",
		"links/1.key": pubKey + "\n",
	}
	for name, text := range files {
		all[name] = text
	}
	var staged struct{ ID string }
	out, err := c.Helper.Do([]string{"backup-stage"}, bytes.NewReader(crafted(t, all, nil)))
	if err != nil || json.Unmarshal(out, &staged) != nil {
		t.Fatal(err, string(out))
	}
	k.guard, k.leaked, k.dns = []string{phoneIP}, nil, map[string]bool{}
	var answer struct{ Notes []string }
	if out, err = c.Helper.Do([]string{"backup-restore", "id=" + staged.ID}, nil); err != nil || json.Unmarshal(out, &answer) != nil {
		t.Fatal(err, string(out))
	}
	k.guard = nil
	return c, k, answer.Notes, ran
}

const (
	settings = "INTERFACE=wg0\nPORT=51820\nHOST=1.2.3.4\nSUBNET=10.8.0.0/24\n"
	withExit = `{"lan_access":%v,"lan_subnet":"192.168.1.0/24","links":{"uk":{"slot":1,"pub":"` + pubKey + `","exit":true,"lans":[],"provider":"pia",` +
		`"endpoint":"203.0.113.9:1337","address":"10.20.30.40","ask":"10.0.0.243"}},"exits":{"phone":"uk"},"exit_direct":["phone"]}`
)

// While a backup comes back, and after it, a device with an exit does not go out here; not even when the backup is of a
// server with another network.
func TestARestoreHoldsEverything(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"the same kind of server": {serverArc: settings + "LAN_INTERFACE=eth0\n", "state/network.json": fmt.Sprintf(withExit, false)},
		"one with a LAN":          {serverArc: settings, "state/network.json": fmt.Sprintf(withExit, true)},
		"another card":            {serverArc: settings + "LAN_INTERFACE=ens18\n", "state/network.json": fmt.Sprintf(withExit, false)},
	} {
		_, k, notes, _ := restored(t, files)
		// What was open before is that of the server until then; from WireGuard's new start on nothing leaves.
		from := slices.IndexFunc(k.leaked, func(l string) bool { return strings.Contains(l, "wg-quick up") })
		if from >= 0 {
			t.Errorf("%s: %s", name, strings.Join(k.leaked[from:], "\n"))
		}
		if got := k.leaks(phoneIP); len(got) > 0 {
			t.Errorf("%s: afterwards: %v", name, got)
		}
		if said := strings.Contains(strings.Join(notes, " "), "network of the other server"); said != (name == "one with a LAN") {
			t.Errorf("%s: %q", name, notes)
		}
	}
}

// A backup can come from anybody. Nothing in it runs as root.
func TestABackupRunsNothing(t *testing.T) {
	const ours = "PostUp = iptables -I DOCKER-USER -i wg0 -o wg0 -j ACCEPT\n"
	c, _, notes, ran := restored(t, map[string]string{serverArc: settings, "wireguard/wg0.conf": "[Interface]\nPrivateKey = x\nAddress = 10.8.0.1/24\n" + ours +
		"postup=id > /tmp/owned\n  PreDown = reboot # really\nTable = off\nSaveConfig = true\nPost\x00Up = id\nPostUp\nDNS = 1.1.1.1\n\n# phone\n[Peer]\nPublicKey = PUB1\nAllowedIPs = 10.8.0.2/32\n"})
	if want := "[Interface]\nPrivateKey = x\nAddress = 10.8.0.1/24\n" + ours + "\n# phone\n[Peer]\nPublicKey = PUB1\nAllowedIPs = 10.8.0.2/32\n"; readText(c.wgConf()) != want {
		t.Errorf("%q", readText(c.wgConf()))
	}
	if !slices.Contains(ran, "wg-quick up wg0") || !strings.Contains(strings.Join(notes, " "), "PreDown = reboot") {
		t.Error(ran, notes)
	}
}
