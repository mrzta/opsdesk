package root

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A PC shares the network it is on: with the devices it is for, and with nobody else, also after one of them is removed. What
// goes there never leaves over this server's own card, and an exit node stays what it is.
func TestASharedNetwork(t *testing.T) {
	const lan, there = "192.168.50.0/24", "192.168.50.20"
	c, k := directCall(t)
	if err := writeNew(c.linkKeyFile(3), pubKey+"\n", 0o600); err != nil {
		t.Fatal(err)
	}
	reaches := func(ip string) string {
		return k.through("filter FORWARD", packet{from: ip, to: there, out: "opsx3", port: "445"})
	}
	share := func(who string) { k.must(t, c, `link-set nas {"pub":"`+pubKey+`","lans":["`+lan+`"],"for":`+who+`}`) }

	share(`["phone"]`)
	if l := c.loadNet().Links["nas"]; l == nil || l.Slot != 3 || l.Exit || !slices.Equal(l.For, []string{"phone"}) {
		t.Fatalf("%+v", l)
	}
	if !k.cards["opsx3"] {
		t.Error("no link:", k.cards)
	}
	if a, b := reaches(phoneIP), reaches("10.8.0.9"); a != "ACCEPT" || b != "DROP" {
		t.Errorf("the phone: %q, another device: %q", a, b)
	}
	if out := k.through("filter FORWARD", packet{from: phoneIP, to: "192.0.2.1", out: "opsx3", port: "443"}); out != "DROP" {
		t.Errorf("the internet through it: %q", out)
	}
	// With an exit node chosen, as before: nothing of the internet leaves here, and the network is still there.
	k.must(t, c, "exit-set phone uk")
	if got := strings.Join(k.leaks(phoneIP), ", "); strings.Contains(got, "eth0") || strings.Contains(got, "opsx3") || !strings.Contains(got, "opsx1") || reaches(phoneIP) != "ACCEPT" {
		t.Error("with an exit it goes out over:", got)
	}
	k.must(t, c, "exit-direct phone uk")
	if got := reaches(phoneIP); got != "ACCEPT" || len(k.leaks(phoneIP)) > 0 {
		t.Errorf("straight to an exit: %q, leaks %v", got, k.leaks(phoneIP))
	}
	// The PC that shares may have an exit node as well.
	k.must(t, c, "exit-set nas uk")
	if got := c.loadNet(); got.Exits["nas"] != "uk" || len(got.Links["nas"].LANs) != 1 {
		t.Errorf("%+v", got)
	}

	share(`null`)
	if got := reaches("10.8.0.9"); got != "ACCEPT" {
		t.Errorf("shared with all: %q", got)
	}
	share(`["phone"]`)
	k.must(t, c, "remove phone")
	if l := c.loadNet().Links["nas"]; l.For == nil || len(l.For) > 0 {
		t.Errorf("the only one it was for is gone: %+v", l)
	}
	if a, b := reaches(phoneIP), reaches("10.8.0.9"); a != "DROP" || b != "DROP" {
		t.Errorf("now it is for nobody: %q %q", a, b)
	}
	k.must(t, c, `link-set nas {"lans":[]}`)
	if c.loadNet().Links["nas"] != nil || k.cards["opsx3"] || exists(c.linkKeyFile(3)) {
		t.Error("no longer shared, and the link is still there")
	}
	k.must(t, c, `link-set nas {"lans":[]}`) // twice is fine
	if fwd := strings.Join(k.chains["filter "+fwdChain], "\n"); strings.Contains(fwd, lan) {
		t.Error(fwd)
	}
}

// A phone sends everything from its address at the exit node. With that it reaches what it may reach here, and nothing else.
func TestAPhoneWithAnExitReachesASharedNetwork(t *testing.T) {
	const lan, there, outside = "192.168.50.0/24", "192.168.50.20", "10.30.1.7"
	c, k := directCall(t)
	if err := writeNew(c.linkKeyFile(3), pubKey+"\n", 0o600); err != nil {
		t.Fatal(err)
	}
	all, err := c.devices()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range all {
		k.conf += fmt.Sprintf("[Peer]\nPublicKey = %s\nPresharedKey = x\nAllowedIPs = %s/32\n\n", d.Pubkey, d.IP)
	}
	taken := func() bool {
		return strings.Count(k.synced, outside+"/32") == 1 && slices.ContainsFunc(k.routes["-4 main"], func(r ipRow) bool { return r.Dst == outside && r.Dev == "wg0" })
	}
	reaches := func(ip string) string {
		return k.through("filter FORWARD", packet{from: ip, to: there, out: "opsx3", port: "445"})
	}
	share := func(who string) { k.must(t, c, `link-set nas {"pub":"`+pubKey+`","lans":["`+lan+`"],"for":`+who+`}`) }
	share(`["phone"]`)
	k.must(t, c, "exit-direct phone uk "+outside)
	k.guard = []string{phoneIP, outside}
	if !taken() || reaches(outside) != "ACCEPT" || reaches(phoneIP) != "ACCEPT" {
		t.Fatalf("not reached: %v %q %q", k.routes["-4 main"], reaches(outside), reaches(phoneIP))
	}
	if got := k.through("filter FORWARD", packet{from: outside, to: "192.0.2.1", out: "eth0", port: "443"}); got != "DROP" {
		t.Errorf("the internet: %q", got)
	}
	if got := k.through("filter INPUT", packet{from: outside, to: "10.8.0.1", port: "8090"}); got == "DROP" {
		t.Error("the server's own page is closed")
	}
	if !strings.Contains(k.synced, "AllowedIPs = "+phoneIP+"/32, "+outside+"/32\n") {
		t.Errorf("another device got it:\n%s", k.synced)
	}

	share(`["nas"]`) // it is for somebody else now
	if reaches(outside) != "DROP" || reaches(phoneIP) != "DROP" {
		t.Error("no longer for the phone, and still reached")
	}
	share(`null`)
	if reaches(outside) != "ACCEPT" {
		t.Error("for everybody, but not for the phone")
	}
	k.must(t, c, "net-apply")
	k.must(t, c, "exit-direct phone uk "+outside) // twice changes nothing
	if !taken() || reaches(outside) != "ACCEPT" {
		t.Error("applied again, and gone")
	}

	conf := "[Interface]\n"
	for _, d := range all {
		conf += fmt.Sprintf("### begin %s ###\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n### end %s ###\n", d.Name, d.Pubkey, d.IP, d.Name)
	}
	if err := writeNew(c.wgConf(), conf, 0o600); err != nil {
		t.Fatal(err)
	}
	// Switched off and on again: its address comes back with its rules, and not before.
	for _, line := range []string{"off phone", "net-apply", "on phone"} {
		if k.must(t, c, line); taken() != (line == "on phone") {
			t.Errorf("after %s: %v", line, k.synced)
		}
	}
	if reaches(outside) != "ACCEPT" || len(k.leaked) > 0 {
		t.Error("switched off and on:", reaches(outside), k.leaked)
	}
	if _, err := c.Do(strings.Fields(`link-set phone {"pub":"`+pubKey+`","lans":["192.168.50.0/25"],"for":[]}`), strings.NewReader("")); err == nil || !strings.Contains(err.Error(), "nas shares") {
		t.Error("two networks with the same addresses:", err)
	}
	// The very same network from a second device is a spare for the first, and each can go again without the other.
	if err := writeNew(c.linkKeyFile(4), pubKey+"\n", 0o600); err != nil {
		t.Fatal(err)
	}
	k.must(t, c, `link-set phone {"pub":"`+pubKey+`","lans":["`+lan+`"],"for":[]}`)
	if out, err := c.Do([]string{"links-status"}, strings.NewReader("")); err != nil || !strings.Contains(string(out), `"nodes":["nas","phone"]`) {
		t.Errorf("one network from two devices: %v %s", err, out)
	}
	k.must(t, c, `link-set phone {"lans":[]}`)

	// An address that is something else here is not taken.
	for _, bad := range []string{"10.8.0.9", "10.20.30.40", there, "8.8.8.8", "198.18.240.5"} {
		k.must(t, c, "exit-direct phone uk "+bad)
		if taken() || k.through("filter FORWARD", packet{from: bad, to: there, out: "opsx3", port: "445"}) == "ACCEPT" && bad != "10.8.0.9" {
			t.Errorf("took %s: %v", bad, k.routes["-4 main"])
		}
	}
	// It ends with the next choice, with a device that gets the same one, and with the device.
	for _, end := range []string{"exit-direct phone us", "exit-set phone uk", "exit-direct nas uk " + outside, "remove phone"} {
		k.must(t, c, "exit-direct phone uk "+outside)
		if !taken() {
			t.Fatal("not taken before:", end)
		}
		if k.guard = []string{outside}; strings.HasPrefix(end, "exit-direct nas") {
			k.must(t, c, end)
			if st := c.loadNet(); st.Outside["phone"] != "" || st.Outside["nas"] != outside {
				t.Error(st.Outside)
			}
			k.must(t, c, "exit-direct nas uk")
		} else {
			k.must(t, c, end)
		}
		if taken() || len(c.loadNet().Outside) > 0 {
			t.Errorf("%s: %v %v", end, c.loadNet().Outside, k.routes["-4 main"])
		}
	}
	if len(k.leaked) > 0 {
		t.Error(k.leaked)
	}
}
