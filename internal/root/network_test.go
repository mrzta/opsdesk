package root

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const pubKey = "PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP="

// netCall is testCall with OpsDesk's DNS, a LAN card, and two public VPNs that phone can go out through.
func netCall(t *testing.T) (*Call, *netState) {
	t.Helper()
	c := testCall(t)
	st := &netState{Links: map[string]*link{
		"uk": {Slot: 1, Exit: true, Pub: pubKey, Provider: "pia", Address: "10.20.30.40", Endpoint: "203.0.113.9:1337", Ask: "10.0.0.243"},
		"us": {Slot: 2, Exit: true, Pub: pubKey, Provider: "pia", Address: "10.20.30.41", Endpoint: "203.0.113.8:1337", Ask: "10.0.0.243"},
	}}
	conf := strings.Replace(readText(c.serverConf()), "PORT=", "LAN_INTERFACE=eth0\nPORT=", 1)
	for path, text := range map[string]string{c.serverConf(): conf, c.dnsConf(): "", c.linkKeyFile(1): pubKey + "\n", c.linkKeyFile(2): pubKey + "\n"} {
		if err := writeNew(path, text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(c.saveNet(st), c.load(), os.MkdirAll(c.Run, 0o755)); err != nil {
		t.Fatal(err)
	}
	return c, st
}

func TestNetRules(t *testing.T) {
	c, st := netCall(t)
	dnat := func(from string, port int) string {
		return fmt.Sprintf("-i wg0 %s-p udp --dport 53 -j DNAT --to-destination 10.8.0.1:%d", from, port)
	}
	plan := func() (*netPlan, []string, []string, []string) {
		p, err := c.planNet(st)
		if err != nil {
			t.Fatal(err)
		}
		fwd, nat, dns := p.rules()
		return p, fwd, nat, dns
	}
	_, fwd, nat, dns := plan()
	if !slices.Contains(fwd, "-s 10.8.0.0/24 -i wg0 -o eth0 -j ACCEPT") || !slices.Contains(nat, "-s 10.8.0.0/24 -o eth0 -j MASQUERADE") {
		t.Error("devices have no internet:", fwd, nat)
	}
	if dns[0] != "-d 10.8.0.0/24 -j RETURN" || dns[len(dns)-2] != dnat("", 53) {
		t.Error(dns)
	}
	st.Exits = map[string]string{"phone": "uk"}
	_, fwd, _, dns = plan()
	// Only the device that chose the exit may use it, and nothing comes in from there.
	if want := []string{"-i wg0 -o opsx1 -s 10.8.0.2 -j ACCEPT", "-i wg0 -o opsx1 -j DROP", "-i opsx1 -o wg0" + answersOnly, "-i opsx1 -j DROP",
		"-i wg0 -o opsx2 -j DROP"}; !slices.Equal(fwd[:5], want) {
		t.Error(fwd)
	}
	// Nor does that device have this server's internet, whatever the routes say.
	if at := slices.Index(fwd, "-s 10.8.0.2 -i wg0 -o eth0 -j DROP"); at < 0 || at > slices.Index(fwd, "-s 10.8.0.0/24 -i wg0 -o eth0 -j ACCEPT") {
		t.Error(fwd)
	}
	if dns[0] != dnat("-s 10.8.0.2 -d 10.8.0.1 ", 10531) || dns[len(dns)-4] != dnat("-s 10.8.0.2 ", 10531) || !slices.Contains(dns, "-d 192.168.0.0/16 -j RETURN") {
		t.Error(dns)
	}
	// Gone: blocked, not let out here; or here when the device chose that. Then all three say so.
	st.Exits["phone"] = "gone"
	if p, _, _, dns := plan(); p.ways["phone"] != 0 || len(p.home) > 0 || dns[0] != dnat("-s 10.8.0.2 -d 10.8.0.1 ", 10530) {
		t.Error(p.ways, p.home, dns)
	}
	st.Exits["phone"], st.ExitHome = "uk", []string{"phone"}
	st.Links["uk"].Exit = false
	if p, fwd, _, dns := plan(); len(p.ways) > 0 || p.home[0] != "phone" || strings.Contains(fmt.Sprint(fwd, dns), "10.8.0.2") {
		t.Error(p.ways, p.home, fwd, dns)
	}
	st.Links["uk"].LANs = []string{"192.168.50.0/24 -j ACCEPT"}
	if p, _, _, _ := plan(); p.err == nil {
		t.Error("a bad network got into a rule")
	}
}

func TestExitLost(t *testing.T) {
	now := time.Now().Unix()
	uk := &link{Slot: 1, Exit: true}
	for name, x := range map[string]struct {
		seen linkSeen
		home []string
		exit *link
		want bool
	}{
		"answers":               {linkSeen{9, now, now - 900, now - 900}, nil, uk, false},
		"quiet":                 {linkSeen{9, now - 200, now - 900, now - 900}, nil, uk, true},
		"just started":          {linkSeen{0, 0, 0, now - 5}, nil, uk, false},
		"back for 10 seconds":   {linkSeen{9, now, now - 10, now - 900}, []string{"phone"}, uk, true},
		"back for 100 seconds":  {linkSeen{9, now, now - 100, now - 900}, []string{"phone"}, uk, false},
		"is no exit any longer": {linkSeen{9, now, now - 900, now - 900}, nil, nil, true},
	} {
		p := &netPlan{seen: linksSeen{map[string]linkSeen{"opsx1": x.seen}, x.home}}
		if p.goesHome("phone", x.exit) != x.want {
			t.Error(name)
		}
	}
}

func TestOfferedLANs(t *testing.T) {
	c, _ := netCall(t)
	lan, now := "192.168.50.0/24", time.Now().Unix()
	p := &netPlan{Call: c, links: []*link{{Slot: 1, Name: "pve", LANs: []string{lan}}, {Slot: 2, Name: "worker", LANs: []string{lan}}}}
	for _, x := range []struct {
		alive, using, via string
	}{{"", "", "pve"}, {"opsx1 opsx2", "", "pve"}, {"opsx2", "opsx1", "worker"}, {"opsx1 opsx2", "opsx2", "worker"}} {
		seen := linksSeen{cards: map[string]linkSeen{}}
		for _, card := range strings.Fields(x.alive) {
			seen.cards[card] = linkSeen{At: now}
		}
		got := p.offeredLANs(seen, []ipRow{{Dst: lan, Dev: x.using}})
		if len(got) != 1 || got[0].Via != x.via || len(got[0].Nodes) != 2 {
			t.Errorf("%+v: %+v", x, got)
		}
	}
}

func TestNetworkRefusals(t *testing.T) {
	good := map[string]string{"provider": "pia", "key": pubKey, "pub": pubKey, "endpoint": "203.0.113.9:1337", "address": "10.20.30.44", "ask": "10.0.0.243"}
	with := func(k, v string) string {
		changed := maps.Clone(good)
		changed[k] = v
		text, _ := json.Marshal(changed)
		return string(text)
	}
	for _, x := range [][3]string{ // command, stdin, refusal
		{"net-apply lan=on lan_subnet=10.8.0.0/16", "", "This overlaps the VPN network 10.8.0.0/24; devices could not tell them apart."},
		{"net-apply lan_subnet=8.8.8.0/24", "", "LAN subnet '8.8.8.0/24' must be a private IPv4 CIDR (/8-/30)"},
		{"net-apply lan=on", "", "this server has no private network of its own, so there is no LAN to reach"},
		{"net-apply lan=on lan_subnet=192.168.1.0/24 client=phone", "", "phone is a full-tunnel client; LAN access does not apply"},
		{"net-apply speed=9", "", "unknown net-apply key 'speed'"},
		{"client-allowed phone 10.8.0.0/33", "", "bad network: '10.8.0.0/33' does not appear to be an IPv4 or IPv6 network"},
		{"client-allowed tv 10.8.0.0/24", "", "no such client"},
		{"exit-set phone phone", "", "a node can't be its own exit"},
		{"exit-set phone nas", "", "nas is not an exit node"},
		{"exit-set tv uk", "", "no such client"},
		{"exit-set phone uk maybe", "", "usage: exit-set DEVICE [NODE [home|block]]"},
		{"exit-direct phone", "", "usage: exit-direct DEVICE NODE [ADDRESS]"},
		{"exit-direct phone nas", "", "nas is not an exit node"},
		{`link-set phone {"exit":true}`, "", "bad public key"},
		{`link-set phone {"pub":"` + pubKey + `","lans":["10.8.0.0/16"]}`, "", "that network is the VPN's own"},
		{`link-set phone {"pub":"` + pubKey + `","lans":["8.8.8.0/24"]}`, "", "LAN subnet '8.8.8.0/24' must be a private IPv4 CIDR (/8-/30)"},
		{`link-set phone {"pub":"` + pubKey + `","lans":["192.168.50.0/24"],"for":["tv"]}`, "", "no such client"},
		{"provider-set phone", with("", ""), "a device already has that name"},
		{"provider-set de", with("address", "10.8.0.77"), "the provider gives an address that this VPN already uses"},
		{"provider-set de", with("key", ""), "the private key is missing"},
		{"provider-set de", with("endpoint", "203.0.113.9:1337\nPostUp = x"), "The port must be 1-65535"},
		{"provider-set de", with("endpoint", "vpn.example.net:1337"), "the provider's addresses are not valid"},
		{"provider-set de", with("pub", "x"), "the provider's keys are not valid"},
		{"provider-remove de", "", "no such provider"},
	} {
		c, _ := netCall(t)
		before := readText(c.netFile())
		if _, err := c.Do(strings.Fields(x[0]), strings.NewReader(x[1])); err == nil || err.Error() != x[2] {
			t.Errorf("%s: %v", x[0], err)
		}
		var was, is netState
		if json.Unmarshal([]byte(before), &was) != nil || !readJSON(c.netFile(), &is) || was.String() != is.String() || len(is.Links) != 2 {
			t.Errorf("%s: something was saved: %s", x[0], readText(c.netFile()))
		}
	}
}

// No program runs here, so the firewall refuses everything: each change is taken back, a provider's key too.
func TestFailedNetworkChange(t *testing.T) {
	for _, x := range [][2]string{
		{"exit-set phone us home"}, {"exit-set phone"}, {"exit-direct phone us"}, {"provider-remove uk"},
		{"provider-set uk", `{"key":"` + strings.Repeat("N", 43) + `=","pub":"` + pubKey + `","endpoint":"1.2.3.4:5","address":"10.1.1.1","ask":"10.1.1.2"}`},
	} {
		c, st := netCall(t)
		st.Exits = map[string]string{"phone": "uk"}
		if err := c.saveNet(st); err != nil {
			t.Fatal(err)
		}
		before := readText(c.netFile())
		if _, err := c.Do(strings.Fields(x[0]), strings.NewReader(x[1])); err == nil || !strings.HasPrefix(err.Error(), "iptables ") {
			t.Errorf("%s: %v", x[0], err)
		}
		if now := readText(c.netFile()); now != before || readText(c.linkKeyFile(1)) != pubKey+"\n" {
			t.Errorf("%s: %s", x[0], now)
		}
	}
}

func TestLANInProfiles(t *testing.T) {
	c, _ := netCall(t)
	lan, old := "192.168.1.0/24", "192.168.7.0/24"
	for _, x := range []struct {
		has  string
		on   bool
		want string
	}{
		{"10.8.0.0/24", true, "10.8.0.0/24, " + lan},
		{"10.8.0.0/24, " + lan, true, "10.8.0.0/24, " + lan},
		{"10.8.0.0/24, " + lan, false, "10.8.0.0/24"},
		{old, true, lan},
		{"10.8.0.0/24, " + old, false, "10.8.0.0/24"},
		{lan, false, lan}, // it would have no network left
	} {
		if err := writeNew(c.profile("phone"), "[Peer]\nAllowedIPs = "+x.has+"\n", 0o600); err != nil {
			t.Fatal(err)
		}
		changed, err := c.setLAN("phone", lan, old, x.on)
		if got := strings.TrimSpace(strings.TrimPrefix(readText(c.profile("phone")), "[Peer]\nAllowedIPs = ")); got != x.want || changed != (x.has != x.want) || (err != nil) != (x.has == lan && !x.on) {
			t.Errorf("%+v: %q %v %v", x, got, changed, err)
		}
	}
}

func TestHandmade(t *testing.T) {
	c, _ := netCall(t)
	text := "[Interface]\nPostUp = iptables -I DOCKER-USER -i wg0 -o wg0 -j ACCEPT\n PostDown=iptables  -D DOCKER-USER -i wg0 -o wg0 -j ACCEPT \n" +
		"PostUp = iptables -I DOCKER-USER -i wg0 -o wg1 -j ACCEPT\n"
	if got := c.handmade().ReplaceAllString(text, ""); got != "[Interface]\nPostUp = iptables -I DOCKER-USER -i wg0 -o wg1 -j ACCEPT\n" {
		t.Errorf("%q", got)
	}
}

// What is done in which order when an exit is chosen, again, and left. The programs are scripts that note their
// command and answer with the file of that name.
func TestNetworkOrder(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs a shell")
	}
	c, st := netCall(t)
	bin, answers, calls := c.Tools[0], t.TempDir(), filepath.Join(t.TempDir(), "calls")
	for _, name := range []string{"ip", "wg", "iptables", "iptables-restore", "ip6tables", "ip6tables-restore", "conntrack"} {
		script := `#!/bin/sh
PATH=/usr/bin:/bin
echo "` + name + ` $*" >> ` + calls + `
[ ` + name + ` != iptables-restore ] || { sed -n 's/^:/  /p' >> ` + calls + `; echo x >> "` + answers + `/iptables -t nat -S OPSDESK-DNS"; }
case "$*" in *"-C "*) exit 1 ;; esac
cat "` + answers + `/` + name + ` $*" 2>/dev/null || true
`
		if err := writeNew(filepath.Join(bin, name), script, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	answer := func(command, text string) {
		if err := os.WriteFile(filepath.Join(answers, command), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	apply := func(short ...string) {
		t.Helper()
		_ = os.Remove(calls)
		if err := c.applyNetwork(st); err != nil {
			t.Fatal(err)
		}
		var got []string
		for line := range strings.Lines(readText(calls)) {
			for _, s := range []string{"  OPSDESK-FWD", "  OPSDESK-NAT", "  OPSDESK-DNS", "ip link add opsx1", "ip link set opsx1", "wg syncconf opsx1",
				"iptables -t filter -I INPUT 1 -i opsx1", "ip -4 route replace unreachable", "ip -4 rule add pref 5181", "ip -4 rule del pref 5181", "conntrack -D -s 10.8.0.2"} {
				if strings.HasPrefix(line, s) {
					got = append(got, strings.TrimSpace(s))
				}
			}
		}
		if !slices.Equal(got, short) {
			t.Errorf("%s\ngot  %q\nwant %q", readText(calls), got, short)
		}
	}
	delete(st.Links, "us")
	st.Exits = map[string]string{"phone": "uk"}
	apply("OPSDESK-FWD", "OPSDESK-NAT", "ip link add opsx1", "iptables -t filter -I INPUT 1 -i opsx1", "wg syncconf opsx1", "ip link set opsx1",
		"OPSDESK-DNS", "ip -4 route replace unreachable", "ip -4 rule add pref 5181", "conntrack -D -s 10.8.0.2")
	answer("ip -j link show", `[{"ifname":"wg0","mtu":1420},{"ifname":"opsx1","mtu":1420}]`)
	answer("ip -j -4 rule show", `[{"priority":5180,"src":"all","table":"main"},{"priority":5181,"src":"10.8.0.2","iif":"wg0","table":"51901"}]`)
	apply("OPSDESK-FWD", "OPSDESK-NAT", "iptables -t filter -I INPUT 1 -i opsx1", "wg syncconf opsx1", "ip link set opsx1", "OPSDESK-DNS", "ip -4 route replace unreachable")
	st.Exits = nil
	apply("OPSDESK-FWD", "OPSDESK-NAT", "iptables -t filter -I INPUT 1 -i opsx1", "wg syncconf opsx1", "ip link set opsx1", "OPSDESK-DNS", "ip -4 rule del pref 5181", "conntrack -D -s 10.8.0.2")

	// A network this server is on is never sent through a node, also when a DHCP client made the route.
	answer("ip -j -4 addr show", `[{"ifname":"eth0","addr_info":[{"local":"192.168.50.7","prefixlen":24}]},{"ifname":"wg0","addr_info":[{"local":"10.8.0.1","prefixlen":24}]}]`)
	st.Links["uk"].LANs = []string{"192.168.50.0/24"}
	p, err := c.planNet(st)
	if err != nil {
		t.Fatal(err)
	}
	if lans := p.offeredLANs(p.seen, nil); fmt.Sprint(c.ownNetworks()) != "[192.168.50.0/24]" || lans[0].Via != "" {
		t.Errorf("%+v", lans)
	}

	// Forwarding that something switched off is on again.
	forward := filepath.Join(c.Sys, "net", "ipv4", "ip_forward")
	if err := writeNew(forward, "0\n", 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.applyNetwork(st); err != nil || readText(forward) != "1\n" {
		t.Error(err, readText(forward))
	}
}

// An idle node may send nothing for two minutes, so each look asks it for an answer, through its own card.
func TestKnock(t *testing.T) {
	heard, err := net.ListenPacket("udp4", "127.0.0.1:9")
	if err != nil || runtime.GOOS != "linux" {
		t.Skip("needs Linux and root")
	}
	defer heard.Close()
	knock("nosuchcard", "127.0.0.1")
	knock("lo", "127.0.0.1")
	for _, want := range []bool{true, false} {
		_ = heard.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if n, _, err := heard.ReadFrom(make([]byte, 9)); n > 0 || (err == nil) != want {
			t.Error(n, err)
		}
	}
}

func TestDamagedStateLetsNobodyOut(t *testing.T) {
	c := testCall(t)
	if err := writeNew(c.netFile(), `{"exits": {"phone": "PIA`, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, argv := range [][]string{{"net-apply"}, {"net-apply", "c2c=on"}, {"exit-set", "phone"}} {
		if _, err := c.Do(argv, nil); err == nil || !strings.Contains(err.Error(), "is damaged; restore a backup") {
			t.Error(argv, err)
		}
	}
	if !strings.HasSuffix(readText(c.netFile()), "PIA") {
		t.Error("the damaged file was replaced")
	}
}
