package root

import (
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

const (
	guestIP = "10.8.0.4"
	lanPC   = "192.168.1.20" // in the network that this server is in
)

// threeDevices are phone and nas, as always, and a guest.
func threeDevices(t *testing.T) (*Call, *kernel) {
	t.Helper()
	c, k := directCall(t)
	if err := writeOver(c.clientsFile(), readText(c.clientsFile())+fmt.Sprintf("guest PUB9 1700000000 %d\n", ipNumber(netip.MustParseAddr(guestIP)))); err != nil {
		t.Fatal(err)
	}
	return c, k
}

func (c *Call) mayReach(t *testing.T, reach string) {
	t.Helper()
	if err := c.told(t, "names-set", `{"names":{},"reach":`+reach+`}`); err != nil {
		t.Fatal(err)
	}
}

// Who reaches whom, with the switch for all devices off and on. It never works the other way round, but answers always come back.
func TestWhoReachesWhom(t *testing.T) {
	c, k := threeDevices(t)
	ips := map[string]string{"phone": phoneIP, "nas": nasIP, "guest": guestIP}
	pairs := func() string {
		out := []string{}
		for _, a := range slices.Sorted(maps.Keys(ips)) {
			for _, b := range slices.Sorted(maps.Keys(ips)) {
				if a != b && k.through("filter FORWARD", packet{from: ips[a], to: ips[b], out: "wg0", port: "3389"}) == "ACCEPT" {
					out = append(out, a+">"+b)
				}
				if a != b && k.through("filter FORWARD", packet{from: ips[a], to: ips[b], out: "wg0", port: "3389", answer: true}) != "ACCEPT" {
					t.Errorf("%s can not answer %s", a, b)
				}
			}
		}
		return strings.Join(out, " ")
	}
	all := "guest>nas guest>phone nas>guest nas>phone phone>guest phone>nas"
	for _, x := range []struct{ reach, off, on string }{
		{`{"phone":["?","nas"],"nas":["?","phone"],"guest":["?"]}`, "nas>phone phone>nas", all},
		{`{"phone":["?","nas"],"nas":["?","phone"],"guest":[]}`, "nas>phone phone>nas", "nas>guest nas>phone phone>guest phone>nas"},
		{`{"phone":["*"],"nas":["?"],"guest":["nas"]}`, "guest>nas phone>guest phone>nas", "guest>nas nas>guest nas>phone phone>guest phone>nas"},
		{`{"phone":["*"],"nas":["*"],"guest":["*"]}`, all, all},
		{`{"phone":["gone","phone","nas"],"nas":[]}`, "phone>nas", "guest>nas guest>phone phone>nas"}, // the guest has no rule
		{`{}`, "", all},
	} {
		c.mayReach(t, x.reach)
		for state, want := range map[string]string{"off": x.off, "on": x.on} {
			k.must(t, c, "net-apply c2c="+state)
			if got := pairs(); got != want {
				t.Errorf("%s, switch %s: %q, not %q", x.reach, state, got, want)
			}
		}
	}
	// The next one with its name, or its address, gets nothing of it.
	c.mayReach(t, `{"phone":["*"],"nas":["guest"],"guest":["*"]}`)
	k.must(t, c, "net-apply c2c=on")
	if got := k.through("filter FORWARD", packet{from: "10.8.0.9", to: nasIP, out: "wg0", port: "22"}); got != "DROP" {
		t.Error("an address that is nobody's reaches a device:", got)
	}
	k.must(t, c, "remove guest")
	st := c.loadNet()
	if _, there := st.Reach["guest"]; there || len(st.Reach["nas"]) != 0 {
		t.Error(st.Reach)
	}
	if got := k.through("filter FORWARD", packet{from: guestIP, to: nasIP, out: "wg0", port: "22"}); got != "DROP" {
		t.Error("removed, and still let through:", got)
	}
}

// Without any rule it is as the switch says, as it was before there were rules.
func TestBeforeAnybodySaidIt(t *testing.T) {
	c, k := threeDevices(t)
	for state, want := range map[string]string{"off": "DROP", "on": "ACCEPT"} {
		k.must(t, c, "net-apply c2c="+state)
		if got := k.through("filter FORWARD", packet{from: guestIP, to: nasIP, out: "wg0", port: "22"}); got != want {
			t.Errorf("%s: %q", state, got)
		}
	}
	if err := c.told(t, "names-set", `{"names":{}}`); err != nil || c.loadNet().Reach != nil {
		t.Error(err, c.loadNet().Reach)
	}
}

// The network that this server is in, and what else runs on this server.
func TestAGuestIsNotAtHome(t *testing.T) {
	t.Setenv("OPSDESK_HOST_IP", "192.168.1.10/24")
	const outside = "10.30.1.7"
	c, k := threeDevices(t)
	k.must(t, c, "net-apply lan=on lan_subnet=192.168.1.0/24")
	forward := func(from, to, port string) string {
		return k.through("filter FORWARD", packet{from: from, to: to, out: "eth0", port: port})
	}
	asks := func(from, port string) bool {
		return k.through("filter INPUT", packet{from: from, to: "10.8.0.1", port: port}) != "DROP"
	}
	c.mayReach(t, `{"nas":["*"],"guest":["phone"]}`)
	for _, from := range []string{guestIP, nasIP} { // "*" is devices: the network here is said on its own
		if a, b, d := forward(from, lanPC, "445"), forward(from, "10.1.2.3", "80"), forward(from, "169.254.169.254", "80"); a != "DROP" || b != "DROP" || d != "DROP" {
			t.Errorf("%s: %q %q %q", from, a, b, d)
		}
		if got := forward(from, "192.0.2.1", "443"); got != "ACCEPT" {
			t.Errorf("%s has no internet: %q", from, got)
		}
		if got := forward(from, "192.168.1.10", "443"); got != "DROP" {
			t.Errorf("another door of this server for %s: %q", from, got)
		}
		if asks(from, "22") || asks(from, "445") || !asks(from, "53") {
			t.Errorf("what %s may ask of this server: ssh %v, files %v, DNS %v", from, asks(from, "22"), asks(from, "445"), asks(from, "53"))
		}
	}
	if forward(phoneIP, lanPC, "445") != "ACCEPT" || !asks(phoneIP, "22") {
		t.Error("the phone lost what it had")
	}
	// A phone with one tunnel for its exit and this server sends from another address.
	k.must(t, c, "exit-direct guest uk "+outside)
	if forward(outside, lanPC, "445") != "DROP" || asks(outside, "22") {
		t.Error("around it by the address at the exit")
	}
	c.mayReach(t, `{"guest":["@lan"]}`)
	if forward(outside, lanPC, "445") != "ACCEPT" || !asks(outside, "22") || forward(phoneIP, lanPC, "445") != "ACCEPT" {
		t.Error("said again, and not followed")
	}
}

// A network that a PC shares: whoever may not reach the PC does not reach what is behind it.
func TestASharedNetworkFollowsTheRules(t *testing.T) {
	const lan, there = "192.168.50.0/24", "192.168.50.20"
	c, k := threeDevices(t)
	if err := writeNew(c.linkKeyFile(3), pubKey+"\n", 0o600); err != nil {
		t.Fatal(err)
	}
	reaches := func(ip string) string {
		return k.through("filter FORWARD", packet{from: ip, to: there, out: "opsx3", port: "445"})
	}
	for _, x := range []struct{ who, reach, guest string }{
		{`null`, `{"phone":["?"],"nas":["?"],"guest":[]}`, "DROP"},
		{`null`, `{"phone":["?"],"nas":["?"],"guest":["phone"]}`, "DROP"},
		{`null`, `{"phone":["?"],"nas":["?"],"guest":["nas"]}`, "ACCEPT"},
		{`null`, `{"phone":["?"],"nas":["?"],"guest":["?"]}`, "ACCEPT"},
		{`["phone","guest"]`, `{"phone":["nas"],"nas":["?"],"guest":[]}`, "DROP"},
		{`["phone"]`, `{"phone":["nas"],"nas":["?"],"guest":["*"]}`, "DROP"}, // both have to agree
	} {
		k.must(t, c, `link-set nas {"pub":"`+pubKey+`","lans":["`+lan+`"],"for":`+x.who+`}`)
		c.mayReach(t, x.reach)
		if got := reaches(guestIP); got != x.guest {
			t.Errorf("for %s, %s: the guest %q, not %q", x.who, x.reach, got, x.guest)
		}
		if got := reaches(phoneIP); got != "ACCEPT" {
			t.Errorf("for %s, %s: the phone %q", x.who, x.reach, got)
		}
	}
	// The PC that shares keeps its own link, also when it may reach nothing here.
	c.mayReach(t, `{"nas":[]}`)
	if port := c.loadNet().Links["nas"].table(); k.through("filter INPUT", packet{from: nasIP, to: "10.8.0.1", port: port}) == "DROP" {
		t.Error("it can not share its network any more")
	}
}

// Names of other devices are hidden from those that may not reach them, whichever DNS server they ask, and never at the price of a leak.
func TestHiddenNames(t *testing.T) {
	c, k := threeDevices(t)
	asked := func(from, server string) string {
		p := packet{from: from, to: server, port: "53"}
		to := k.through("nat PREROUTING", p)
		if to == "" {
			to = server + ":53"
		}
		if p.to, p.port, _ = strings.Cut(to, ":"); k.through("filter INPUT", p) == "DROP" {
			return "closed"
		}
		return p.port
	}
	names := `{"names":{"nas":"10.8.0.3"},"ending":"home.lab","alone":true,"reach":{"phone":["*"],"nas":["?","phone"],"guest":[]}}`
	if err := c.told(t, "names-set", names); err != nil {
		t.Fatal(err)
	}
	check := func(when, from, want string) {
		t.Helper()
		for _, server := range []string{"10.8.0.1", "9.9.9.9"} {
			if got := asked(from, server); got != want {
				t.Errorf("%s: %s asks %s at %s, not %s", when, from, server, got, want)
			}
		}
	}
	check("may reach all", phoneIP, "53")
	check("no rule of its own", nasIP, "53")
	check("a guest", guestIP, "10600")
	for _, port := range []string{"53", "10530", "10531", "10590"} {
		if k.through("filter INPUT", packet{from: guestIP, to: "10.8.0.1", port: port}) != "DROP" {
			t.Error("the guest goes around it by port", port)
		}
	}
	k.must(t, c, "exit-set guest uk") // its questions still leave through the exit
	check("a guest with an exit", guestIP, "10601")
	k.must(t, c, "exit-direct guest uk") // it asks there by itself: here nobody answers
	k.dns["10600"], k.dns["10601"] = true, true
	k.guard = []string{guestIP}
	k.must(t, c, "net-apply")
	k.guard = nil
	check("a guest that goes there straight", guestIP, "closed")
	k.must(t, c, "exit-set guest uk")
	st := c.loadNet()
	st.Exits["guest"] = "gone"
	if err := c.changeNet(st, nil); err != nil {
		t.Fatal(err)
	}
	if got := asked(guestIP, "9.9.9.9"); got != "10530" && got != "closed" { // where nobody listens
		t.Error("its exit is gone, and its names are asked at", got)
	}
	if len(k.leaked) > 0 {
		t.Error(k.leaked)
	}
	if err := c.told(t, "names-set", `{"names":{},"ending":""}`); err != nil { // no names: nothing to hide
		t.Fatal(err)
	}
	k.must(t, c, "exit-set phone uk")
	if st = c.loadNet(); st.hasNames() || asked(phoneIP, "9.9.9.9") != "10531" {
		t.Error("without names:", asked(phoneIP, "9.9.9.9"))
	}
}

// Nothing that is no device, and none of our own words, gets in.
func TestReachIsChecked(t *testing.T) {
	c, _ := threeDevices(t)
	c.mayReach(t, `{"phone":["-j ACCEPT","nas; reboot","0.0.0.0/0","@other","nas","nas"],"x -j ACCEPT":["*"]}`)
	if got := c.loadNet().Reach; len(got) != 1 || !slices.Equal(got["phone"], []string{"nas"}) {
		t.Error(got)
	}
}

// An old server with an IPv6 network: without a rule nobody touches it, with one that device has none.
func TestIPv6OfADeviceWithARule(t *testing.T) {
	c, k := threeDevices(t)
	six, inner := "", c.Stand
	c.Stand = func(stdin string, argv []string) result {
		if strings.HasPrefix(argv[0], "ip6tables") {
			six += strings.Join(argv, " ") + "\n" + stdin
			return result{}
		}
		return inner(stdin, argv)
	}
	c.mayReach(t, `{"phone":["?","nas"]}`)
	if strings.Contains(six, "restore") || strings.Contains(six, "DROP") {
		t.Error("changed without a rule:", six)
	}
	c.mayReach(t, `{"guest":["nas"]}`)
	const guest = "-s fd11:5ee::a08:4 -i wg0 -j DROP" // the network is in the settings of these tests
	if strings.Count(six, "-j DROP") != 1 || !strings.Contains(six, guest) {
		t.Errorf("no %q in %s", guest, six)
	}
	if k.through("filter FORWARD", packet{from: guestIP, to: phoneIP, out: "wg0", port: "22"}) != "DROP" {
		t.Error("and over IPv4")
	}
}

// The ways around the rules that a review found.
func TestNoWayAroundTheRules(t *testing.T) {
	const spare = "10.8.0.77"
	t.Setenv("OPSDESK_HOST_IP", "203.0.113.10/24") // on the internet
	c, k := threeDevices(t)
	var ran []string
	inner := c.Stand
	c.Stand = func(stdin string, argv []string) result {
		if argv[0] == "conntrack" && argv[len(argv)-1] != "53" { // the DNS moves on its own
			ran = append(ran, strings.Join(argv, " "))
		}
		return inner(stdin, argv)
	}
	ended := func() string { out := strings.Join(ran, "; "); ran = nil; return out }
	fwd := func(p packet) string { return k.through("filter FORWARD", p) }
	k.must(t, c, "net-apply c2c=on lan=on lan_subnet=192.168.1.0/24")
	if names := `{"names":{"nas":"10.8.0.3","phone":"10.8.0.2"},"ending":"home.lab","alone":true}`; c.told(t, "names-set", names) != nil {
		t.Fatal("names")
	}
	if ended(); len(k.chains["filter "+inChain]) != 0 {
		t.Error("rules without a rule:", k.chains["filter "+inChain])
	}
	rule := `{"names":{"nas":"10.8.0.3","phone":"10.8.0.2"},"reach":{"guest":[]}}`
	if err := c.told(t, "names-set", rule); err != nil {
		t.Fatal(err)
	}

	// What it had open ends, and that of nobody else; and it does not go on as something that the other side began.
	if got := ended(); got != "conntrack -D -s "+guestIP+" -d 10.8.0.0/24" {
		t.Errorf("ended: %q", got)
	}
	if got := fwd(packet{from: nasIP, to: guestIP, out: "wg0", port: "22", proto: "tcp", stray: true}); got != "DROP" {
		t.Error("an old connection goes on the other way round:", got)
	}
	if fwd(packet{from: nasIP, to: guestIP, out: "wg0", port: "22"}) != "ACCEPT" || fwd(packet{from: nasIP, to: phoneIP, out: "wg0", port: "22", proto: "tcp", stray: true}) != "ACCEPT" {
		t.Error("the others lost something")
	}

	// Another container on this server, and this server's own address on the internet.
	if a, b := fwd(packet{from: guestIP, to: "172.18.0.5", out: "br-1", port: "8443"}), fwd(packet{from: nasIP, to: "172.18.0.5", out: "br-1", port: "8443"}); a != "DROP" || b != "" {
		t.Errorf("another container: the guest %q, the nas %q", a, b)
	}
	for port, want := range map[string]string{"8090": "ACCEPT", "443": "ACCEPT", "22": "DROP", "2375": "DROP"} {
		if got := fwd(packet{from: guestIP, to: "203.0.113.10", out: "eth0", port: port, proto: "tcp"}); got != want {
			t.Errorf("port %s of this server from outside: %q", port, got)
		}
	}
	if fwd(packet{from: guestIP, to: "192.0.2.1", out: "eth0", port: "22"}) != "ACCEPT" {
		t.Error("the guest has no internet")
	}

	// A new key is tried on another address: the same rules, from the first moment.
	if err := c.saveNewKeys(map[string]newKey{"guest": {Pub: pubKey, PSK: pubKey, IP: spare, Until: 99999999999, Old: "PUB9"}}); err != nil {
		t.Fatal(err)
	}
	k.must(t, c, "net-apply")
	for what, p := range map[string]packet{
		"another device": {from: spare, to: nasIP, out: "wg0", port: "22"}, "the home network": {from: spare, to: lanPC, out: "eth0", port: "445"},
		"another container": {from: spare, to: "172.18.0.5", out: "br-1", port: "80"},
	} {
		if got := fwd(p); got != "DROP" {
			t.Errorf("%s by a new key: %q", what, got)
		}
	}
	for _, port := range []string{"22", "53", "10531"} {
		if k.through("filter INPUT", packet{from: spare, to: "10.8.0.1", port: port}) != "DROP" {
			t.Errorf("port %s of this server by a new key", port)
		}
	}
	// Switched off, the guest loses that key, and the address its rules: the next device that gets it is another one.
	if err := os.WriteFile(c.wgConf(), []byte("[Interface]\n### begin guest ###\n[Peer]\nPublicKey = "+pubKey+"\nAllowedIPs = "+guestIP+"/32\n### end guest ###\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	k.must(t, c, "off guest")
	if len(c.newKeys()) != 0 {
		t.Error("the new key goes on:", c.newKeys())
	}
	for chain, rules := range k.chains {
		for _, rule := range rules {
			if strings.Contains(rule, spare+"/32") || strings.Contains(rule, spare+" ") {
				t.Errorf("%s still has %s", chain, rule)
			}
		}
	}
	k.must(t, c, "on guest")

	// The DNS of another exit, and of this server, for a device that has an exit.
	k.must(t, c, "exit-set guest uk")
	for port, open := range map[string]bool{"10601": true, "10600": false, "10602": false, "10531": false, "53": false} {
		if got := k.through("filter INPUT", packet{from: guestIP, to: "10.8.0.1", port: port}); (got != "DROP") != open {
			t.Errorf("DNS at %s: %q", port, got)
		}
	}
	k.must(t, c, "exit-set guest")

	// A device that is added while there is a rule somewhere is no guest.
	if err := writeOver(c.clientsFile(), readText(c.clientsFile())+fmt.Sprintf("fresh PUB7 1700000000 %d\n", ipNumber(netip.MustParseAddr("10.8.0.6")))); err != nil {
		t.Fatal(err)
	}
	if err := c.told(t, "names-set", strings.Replace(rule, `"nas":`, `"fresh":"10.8.0.6","nas":`, 1)); err != nil {
		t.Fatal(err)
	}
	if got := fwd(packet{from: "10.8.0.6", to: nasIP, out: "wg0", port: "22"}); got != "ACCEPT" {
		t.Error("a new device, with the switch on:", got)
	}

	// A rule that somebody put above ours, as wg-quick does with one from its file.
	k.chains["filter FORWARD"] = slices.Insert(k.chains["filter FORWARD"], 0, "-i wg0 -o wg0 -j ACCEPT")
	if fwd(packet{from: guestIP, to: nasIP, out: "wg0", port: "22"}) != "ACCEPT" {
		t.Fatal("this test can not see it")
	}
	k.must(t, c, "net-apply")
	if got := k.chains["filter FORWARD"]; got[0] != "-j "+fwdChain || strings.Count(strings.Join(got, "\n"), "-j "+fwdChain) != 1 || fwd(packet{from: guestIP, to: nasIP, out: "wg0", port: "22"}) != "DROP" {
		t.Error("ours is not the first:", got)
	}

	// The switch goes off: whoever has no rule ends as well, once.
	ended()
	k.must(t, c, "net-apply c2c=off")
	if got := ended(); !strings.Contains(got, "-s "+nasIP+" -d 10.8.0.0/24") {
		t.Errorf("ended with the switch: %q", got)
	}
}

// The link of a PC that shares its network is no second door into this server.
func TestTheLinkOfASharingPCIsNoDoor(t *testing.T) {
	c, k := threeDevices(t)
	if err := writeNew(c.linkKeyFile(3), pubKey+"\n", 0o600); err != nil {
		t.Fatal(err)
	}
	k.must(t, c, `link-set nas {"pub":"`+pubKey+`","lans":["192.168.50.0/24"],"for":null}`)
	if in := k.chains["filter INPUT"]; !slices.Contains(in, notCalled("opsx3")) {
		t.Error(in)
	}
}
