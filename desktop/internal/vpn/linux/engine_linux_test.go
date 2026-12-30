package linux

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/wire"
)

type noDNS struct{ servers []netip.Addr }

func (d *noDNS) Set(_ int, s []netip.Addr, _ bool) error { d.servers = s; return nil }
func (d *noDNS) Flush()                                  {}

func run(t *testing.T, line string) string {
	t.Helper()
	out, err := exec.Command("sh", "-ec", line).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", line, err, out)
	}
	return string(out)
}

// reaches says whether an ordinary program gets an answer there.
func reaches(ns, network, to, device string) bool {
	args := []string{"-test.run", "TestDial"}
	c := exec.Command(os.Args[0], args...)
	if ns != "" {
		c = exec.Command("ip", append([]string{"netns", "exec", ns, os.Args[0]}, args...)...)
	}
	c.Env = append(os.Environ(), "DIAL="+network+" "+to+" "+device)
	return c.Run() == nil
}

// TestDial is that program.
func TestDial(t *testing.T) {
	f := strings.Split(os.Getenv("DIAL"), " ")
	if len(f) != 3 {
		t.Skip("only for the test below")
	}
	c, err := (&net.Dialer{Timeout: time.Second, Control: onDevice(f[2])}).Dial(f[0], f[1])
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
}

// TestServe answers on every address, for the test below.
func TestServe(t *testing.T) {
	if os.Getenv("SERVE") == "" {
		t.Skip("only for the test below")
	}
	w, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	for name, port := range map[string]int{"wgs": 51820, "wgx": 51821} {
		text, err := os.ReadFile("/tmp/" + name)
		if err != nil {
			t.Fatal(err)
		}
		k, err := wgtypes.ParseKey(strings.TrimSpace(string(text)))
		if err != nil {
			t.Fatal(err)
		}
		if err := w.ConfigureDevice(name, wgtypes.Config{PrivateKey: &k, ListenPort: &port}); err != nil {
			t.Fatal(err)
		}
	}
	for _, port := range []string{"80", "53", "853"} {
		l, err := net.Listen("tcp", ":"+port)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { _, _ = io.CopyN(c, c, 1); c.Close() }()
			}
		}()
		u, err := net.ListenPacket("udp", ":"+port)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			b := make([]byte, 100)
			for {
				n, from, err := u.ReadFrom(b)
				if err != nil {
					return
				}
				_, _ = u.WriteTo(b[:n], from)
			}
		}()
	}
	fmt.Println("serving")
	time.Sleep(10 * time.Minute)
}

func key(t *testing.T) (string, string) {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.String(), k.PublicKey().String()
}

// TestNothingLeaks runs in a network of its own (see leaks.sh): this PC, its home network with a router, and behind that the internet with
// the VPN's server and an exit node. It tries to get past the VPN in every state.
func TestNothingLeaks(t *testing.T) {
	if os.Getenv("OPSDESK_NETNS") == "" {
		t.Skip("leaks.sh runs it, as root and in a network of its own")
	}
	hostsFile = filepath.Join(t.TempDir(), "hosts")
	_ = os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o600)
	pcKey, pcPub := key(t)
	exitKey, exitPub := key(t)
	server, exit := strings.TrimSpace(os.Getenv("SERVER_PUB")), strings.TrimSpace(os.Getenv("EXIT_PUB"))
	run(t, fmt.Sprintf("ip netns exec net wg set wgs peer %s allowed-ips 10.8.0.2/32", pcPub))
	run(t, fmt.Sprintf("ip netns exec net wg set wgx peer %s allowed-ips 10.9.0.2/32", exitPub))

	dns := &noDNS{}
	e := &Engine{Log: t.Logf, DNS: dns}
	full := machine.Profile{Private: pcKey, Settings: wire.Settings{Addresses: []string{"10.8.0.2/32"}, DNS: []string{"10.8.0.1"}, Allowed: []string{"0.0.0.0/0"},
		Server: wire.Place{Endpoint: "203.0.113.1:51820", PublicKey: server}}}
	const (
		web, home, device = "198.51.100.7:80", "192.168.50.1:80", "lan0"
		six               = "[2001:db8:1::7]:80"
	)
	type try struct {
		ns, network, to, device string
		want                    bool
	}
	check := func(state string, tries ...try) {
		t.Helper()
		for _, x := range tries {
			if got := reaches(x.ns, x.network, x.to, x.device); got != x.want {
				t.Errorf("%s: %+v: %v", state, x, got)
			}
		}
	}
	past := func(state string) { // all the ways around, which have to be closed
		t.Helper()
		check(state, try{"", "tcp4", web, device, false}, try{"", "udp4", web, device, false}, try{"", "tcp6", six, "", false}, try{"", "tcp6", six, device, false},
			try{"", "udp4", "198.51.100.7:53", device, false}, try{"", "udp4", "192.168.50.1:53", "", false}, try{"", "udp4", "192.168.50.1:53", device, false},
			try{"", "tcp4", "192.168.50.1:853", "", false})
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	through := func(name string) string {
		return strings.TrimSpace(run(t, "ip netns exec net wg show "+name+" transfer | cut -f2"))
	}
	check("before", try{"", "tcp4", web, "", true}, try{"", "tcp6", six, "", true}, try{"", "udp4", "192.168.50.1:53", "", true}, try{"box", "tcp4", web, "", true})

	// The rules come before the tunnel, as the machine does it.
	must(e.Protect(machine.RulesFor(full.Settings, true, false, false)))
	past("closed, no tunnel yet")
	check("closed, no tunnel yet", try{"", "tcp4", web, "", false}, try{"", "tcp4", home, "", true}, try{"box", "tcp4", web, "", false})

	must(e.Up(full))
	must(e.Protect(machine.RulesFor(full.Settings, true, false, true)))
	check("connected", try{"", "tcp4", web, "", true}, try{"", "udp4", "10.8.0.1:53", "", true}, try{"", "tcp4", home, "", true}, try{"box", "tcp4", web, "", true})
	past("connected")
	if at, rx, tx := e.Stats(); at.IsZero() || rx == 0 || tx == 0 || through("wgs") == "0" {
		t.Errorf("nothing went through the tunnel: %v %d %d", at, rx, tx)
	}
	if l := e.FindLeaks(); !l.DNSBlocked || l.Around || !l.IPv6Blocked || l.DNS != "10.8.0.1" {
		t.Errorf("the check finds a leak that is not there: %+v", l)
	}
	if got := serverHere(); got != "10.8.0.1" {
		t.Errorf("the server is at %q", got)
	}
	if !e.Answers("10.8.0.2", "10.8.0.1:80") {
		t.Error("the server does not answer inside")
	}

	// The network that this PC is on says that the VPN's addresses are there, as a hostile Wi-Fi can: a route of its own, more precise than the VPN's.
	run(t, "ip netns exec net ip address add 10.8.0.9/32 dev lan")
	run(t, "ip route add 10.8.0.9/32 dev "+device)
	check("a Wi-Fi that calls itself the VPN", try{"", "tcp4", "10.8.0.9:80", "", false}, try{"", "tcp4", "10.8.0.9:80", device, false}, try{"", "udp4", "10.8.0.9:80", device, false},
		try{"box", "tcp4", "10.8.0.9:80", "", false}, try{"", "tcp4", "10.8.0.1:80", "", true}, try{"", "tcp4", home, "", true})
	run(t, "ip route del 10.8.0.9/32 dev "+device)

	must(e.Protect(machine.RulesFor(full.Settings, true, true, true)))
	past("kill switch")
	e.home.look(true, true)
	if network, router := e.Home(); network != "192.168.50.0/24" || len(router) != 17 {
		t.Errorf("at home on %q, router %q", network, router)
	}
	own := netip.MustParseAddr("192.168.50.20")
	if !ping(own, netip.MustParseAddr("192.168.50.1")) || ping(own, netip.MustParseAddr("198.51.100.7")) {
		t.Error("the shared network is reached with the kill switch, and nothing behind its router")
	}
	check("kill switch", try{"", "tcp4", web, "", true}, try{"", "tcp4", home, "", false}, try{"", "tcp4", "10.8.0.1:80", device, false})

	run(t, "ip netns exec net ip link set wgs down")
	past("the server is gone")
	check("the server is gone", try{"", "tcp4", web, "", false}, try{"box", "tcp4", web, "", false})
	run(t, "ip netns exec net ip link set wgs up")

	// Somebody takes the link away.
	run(t, "ip link delete "+Adapter)
	past("no link")
	check("no link", try{"", "tcp4", web, "", false})

	// Straight to an exit node: the server carries only its own network.
	x := machine.ExitProfile{Private: exitKey, Exit: wire.Exit{Name: "away", PublicKey: exit, Endpoint: "203.0.113.2:51821", Address: "10.9.0.2", DNS: []string{"10.9.0.1"}, Networks: []string{"10.8.0.0/24"}}}
	near := full
	near.Settings.Allowed, near.Settings.DNS = []string{"10.8.0.0/24"}, nil
	rules := machine.Rules{Exit: true, Own: []string{"10.8.0.0/24"}, Ranges: []string{"10.8.0.0/24"}, DNS: []string{"10.9.0.1"}, NoIPv6: true, Only: true, Home: true}
	must(e.Up(near))
	must(e.Protect(rules))
	past("waiting for the exit")
	check("waiting for the exit", try{"", "tcp4", web, "", false}, try{"", "tcp4", web, Adapter, false}, try{"", "tcp4", "10.8.0.1:80", "", true})
	must(e.ExitUp(x))
	must(e.Protect(rules))
	was := through("wgs")
	past("through the exit")
	check("through the exit", try{"", "tcp4", web, "", true}, try{"", "udp4", "10.9.0.1:53", "", true}, try{"", "tcp4", "10.8.0.1:80", "", true}, try{"", "udp4", "10.8.0.1:53", "", false},
		try{"", "tcp4", web, Adapter, false})
	if at, _, _ := e.ExitStats(); at.IsZero() || through("wgx") == "0" {
		t.Error("nothing went through the exit")
	}
	t.Log("the server carried", was, "then", through("wgs"))
	e.ExitDown()
	past("the exit is gone")
	check("the exit is gone", try{"", "tcp4", web, "", false})

	// Only the VPN's own network.
	must(e.Protect(machine.RulesFor(near.Settings, true, false, true)))
	check("some networks", try{"", "tcp4", web, "", true}, try{"", "tcp4", "10.8.0.1:80", "", true}, try{"", "tcp4", "10.8.0.1:80", device, false})

	must(e.Down())
	must(e.Protect(machine.Rules{}))
	must(Clear())
	check("off", try{"", "tcp4", web, "", true}, try{"", "tcp6", six, "", true}, try{"", "udp4", "192.168.50.1:53", "", true}, try{"box", "tcp4", web, "", true})
	if l := e.FindLeaks(); l.DNSBlocked || !l.Around || l.IPv6Blocked {
		t.Errorf("the check finds no leak without a VPN: %+v", l)
	}
	if left := run(t, "ip rule; ip -6 rule; ip -br link; nft list tables"); strings.Contains(left, "opsdesk") || strings.Contains(left, "5183") {
		t.Errorf("something stays behind: %s", left)
	}
}

func TestWhoMayAsk(t *testing.T) {
	const groups = "root:x:0:\nadm:x:4:eve\nsudo:x:27:anna,bob\nanna:x:1000:\n"
	for name, want := range map[string]bool{"anna": true, "bob": true, "eve": false, "ann": false, "": false} {
		if inGroup(groups, name, "1001") != want {
			t.Error(name)
		}
	}
	if !inGroup(groups, "carl", "27") {
		t.Error("the main group does not count")
	}
}

func TestNames(t *testing.T) {
	const old = "127.0.0.1 localhost\n10.0.0.1 mine"
	with, err := withNames(old, map[string]string{"b.internal": "10.8.0.4", "a.internal": "10.8.0.3"})
	if err != nil || with != old+"\n"+hostsBegin+"\n10.8.0.3 a.internal\n10.8.0.4 b.internal\n"+hostsEnd+"\n" {
		t.Fatalf("%q %v", with, err)
	}
	if again, err := withNames(with+"10.0.0.2 later\n", nil); err != nil || again != old+"\n10.0.0.2 later\n" {
		t.Errorf("%q %v", again, err)
	}
	if _, err := withNames(old+"\n"+hostsBegin+"\n10.0.0.9 whose\n", nil); err == nil {
		t.Error("a part without an end was taken away")
	}
}
