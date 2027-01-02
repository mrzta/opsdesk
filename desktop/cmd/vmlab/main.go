//go:build linux

// Command vmlab is the only program of a small virtual machine: the server, or one of two PCs with the real tunnel of the Ubuntu app and the
// kernel's own WireGuard. run.sh starts three of them, and says what it looks for.
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	lin "wintray/internal/vpn/linux"
	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/wire"
)

var t0 = time.Now()

func say(f string, a ...any) {
	fmt.Printf("%7.1f %s\n", time.Since(t0).Seconds(), fmt.Sprintf(f, a...))
}
func must(err error, what string) {
	if err != nil {
		say("FAILED %s: %v", what, err)
		time.Sleep(time.Second)
		_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	}
}

func key(role string) (private, public string) {
	s := sha256.Sum256([]byte("vmlab " + role))
	k, _ := ecdh.X25519().NewPrivateKey(s[:])
	return base64.StdEncoding.EncodeToString(s[:]), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

func mustKey(s string) wgtypes.Key { k, err := wgtypes.ParseKey(s); must(err, "key"); return k }

var ip = map[string]string{"s": "198.51.101.1", "a": "198.51.101.2", "b": "198.51.101.3"}
var in = map[string]string{"s": "10.8.0.1", "a": "10.8.0.2", "b": "10.8.0.3"}

type noDNS struct{}

func (noDNS) Set(int, []netip.Addr, bool) error { return nil }
func (noDNS) Flush()                            {}

func main() {
	_ = os.MkdirAll("/proc", 0o755)
	_ = os.MkdirAll("/sys", 0o755)
	_ = unix.Mount("proc", "/proc", "proc", 0, "")
	_ = unix.Mount("sysfs", "/sys", "sysfs", 0, "")
	line, _ := os.ReadFile("/proc/cmdline")
	opt := map[string]string{}
	for _, f := range strings.Fields(string(line)) {
		k, v, _ := strings.Cut(f, "=")
		opt[k] = v
	}
	mods, _ := filepath.Glob("/mods/*.ko")
	sort.Strings(mods)
	for _, m := range mods {
		f, err := os.Open(m)
		must(err, m)
		if err := unix.FinitModule(int(f.Fd()), "", 0); err != nil && err != unix.EEXIST {
			say("module %s: %v", m, err)
		}
		f.Close()
	}
	role := opt["role"]
	if v, _ := strconv.Atoi(opt["skew_"+role]); v != 0 {
		now := time.Now().Add(time.Duration(v) * time.Second)
		ts := unix.NsecToTimespec(now.UnixNano())
		must(unix.ClockSettime(unix.CLOCK_REALTIME, &ts), "clock")
	}
	lo, _ := netlink.LinkByName("lo")
	_ = netlink.LinkSetUp(lo)
	eth, err := netlink.LinkByName("eth0")
	must(err, "eth0")
	a, _ := netlink.ParseAddr(ip[role] + "/24")
	must(netlink.AddrAdd(eth, a), "address")
	must(netlink.LinkSetUp(eth), "up")
	seconds, _ := strconv.Atoi(opt["seconds"])
	end := t0.Add(time.Duration(seconds) * time.Second)
	if role == "s" {
		server()
	} else {
		peer(role, opt, end.Add(-5*time.Second))
	}
	time.Sleep(time.Until(end))
	say("END")
	_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
}

func server() {
	_ = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644)
	link := &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: "wg0", MTU: 1420}}
	must(netlink.LinkAdd(link), "wg0")
	w, err := wgctrl.New()
	must(err, "wgctrl")
	private, _ := key("s")
	pk, port := mustKey(private), 51820
	conf := wgtypes.Config{PrivateKey: &pk, ListenPort: &port}
	for _, r := range []string{"a", "b"} {
		_, pub := key(r)
		conf.Peers = append(conf.Peers, wgtypes.PeerConfig{PublicKey: mustKey(pub), AllowedIPs: []net.IPNet{{IP: net.ParseIP(in[r]).To4(), Mask: net.CIDRMask(32, 32)}}})
	}
	must(w.ConfigureDevice("wg0", conf), "conf")
	a, _ := netlink.ParseAddr(in["s"] + "/24")
	must(netlink.AddrAdd(link, a), "addr")
	must(netlink.LinkSetUp(link), "up")
	say("server is up")
}

func peer(role string, opt map[string]string, end time.Time) {
	other := map[string]string{"a": "b", "b": "a"}[role]
	private, _ := key(role)
	_, serverKey := key("s")
	_, otherKey := key(other)
	e := &lin.Engine{Log: say, DNS: noDNS{}}
	allowed := "0.0.0.0/0" // as on most PCs: the whole internet goes through the VPN
	if opt["some"] != "" {
		allowed = "10.8.0.0/24"
	}
	prof := machine.Profile{Private: private, Settings: wire.Settings{Addresses: []string{in[role] + "/24"}, Allowed: []string{allowed},
		Server: wire.Place{Endpoint: ip["s"] + ":51820", PublicKey: serverKey}}}
	listen := func(port int) {
		w, err := wgctrl.New()
		must(err, "wgctrl")
		defer w.Close()
		must(w.ConfigureDevice(lin.Adapter, wgtypes.Config{ListenPort: &port}), "port")
	}
	up := func(port int) {
		must(e.Up(prof), "engine up")
		listen(port)
		must(e.Protect(machine.RulesFor(prof.Settings, true, false, true)), "protect")
	}
	up(40000)
	say("%s is up", role)
	go func() {
		l, err := net.Listen("tcp4", in[role]+":80")
		must(err, "listen")
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "hello")
			_ = c.Close()
		}
	}()
	probe := func(wait time.Duration) error {
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		defer cancel()
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp4", in[other]+":80")
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(wait))
		_, err = io.ReadAll(c)
		return err
	}
	for probe(2*time.Second) != nil {
		time.Sleep(time.Second)
	}
	say("the other one is reached through the server")
	want := []wire.Peer{{Address: in[other], PublicKey: otherKey, Endpoint: ip[other] + ":40000"}}
	if opt["local"] != "" { // the address on the internet leads nowhere, as with a router that does not turn its own packets round
		want[0].Endpoint, want[0].Local = "198.51.101.77:9", ip[other]+":40000"
	}
	every, _ := strconv.ParseFloat(opt["probe"], 64) // seconds; 0: idle
	if every > 0 {
		go func() {
			bad := time.Time{}
			for time.Now().Before(end) {
				err := probe(900 * time.Millisecond)
				if err != nil && bad.IsZero() {
					bad = time.Now()
					say("PROBE lost: %v", err)
				}
				if err == nil && !bad.IsZero() {
					say("PROBE works again after %.1f s", time.Since(bad).Seconds())
					bad = time.Time{}
				}
				time.Sleep(time.Duration(every * float64(time.Second)))
			}
		}()
	}
	restart, _ := strconv.Atoi(opt["restart_"+role]) // second at which this side's tunnel starts again with another port
	if opt["away"] == role {
		go func() {
			time.Sleep(20 * time.Second)
			eth, _ := netlink.LinkByName("eth0")
			say("the network is away for 25 seconds")
			_ = netlink.LinkSetDown(eth)
			time.Sleep(25 * time.Second)
			_ = netlink.LinkSetUp(eth)
			say("the network is back")
		}()
	}
	if opt["spy"] != "" {
		go spy(role, other, otherKey)
	}
	was, rx, since := false, int64(-1), time.Now()
	for time.Now().Before(end) {
		if restart > 0 && time.Since(t0) > time.Duration(restart)*time.Second {
			restart = 0
			say("RESTART of this tunnel")
			up(40001)
		}
		if v, _ := strconv.Atoi(opt["restart_"+other]); v > 0 && time.Since(t0) > time.Duration(v+12)*time.Second {
			want[0].Endpoint = ip[other] + ":40001" // the server heard it there, and this PC's follower asks every ten seconds
		}
		if v, _ := strconv.Atoi(opt["stop_"+role]); v > 0 && time.Since(t0) > time.Duration(v)*time.Second {
			want = nil // the server does not name the other one any more, or the person switched it off here
		}
		direct, _, err := e.Peers(want)
		if err != nil {
			say("peers: %v", err)
		}
		if got := received(otherKey); got != rx {
			rx, since = got, time.Now()
		}
		if on := len(direct) > 0; on != was {
			was = on
			say("DIRECT=%v (received %d, the last time %.0f s ago)", on, rx, time.Since(since).Seconds())
		}
		time.Sleep(3 * time.Second)
	}
}

// received is how much came directly from the other one.
func received(k string) int64 {
	w, err := wgctrl.New()
	if err != nil {
		return 0
	}
	defer w.Close()
	d, err := w.Device(lin.Adapter)
	if err != nil {
		return 0
	}
	for _, p := range d.Peers {
		if p.PublicKey.String() == k {
			return p.ReceiveBytes
		}
	}
	return 0
}

// spy: b has a service on an address of its own that is not in the VPN, as on a bridge of containers. a asks for it. Then b takes its rule
// away and a asks again: now it has to get there, or this could not have seen anything before either.
func spy(role, other, otherKey string) {
	if role == "b" {
		d, err := netlink.LinkByName("lo")
		must(err, "lo")
		x, _ := netlink.ParseAddr("172.17.0.1/32")
		must(netlink.AddrAdd(d, x), "addr")
		must(netlink.LinkSetUp(d), "up")
		l, err := net.Listen("tcp4", "172.17.0.1:5432")
		must(err, "listen")
		go func() {
			told, err := net.ListenPacket("udp4", in[role]+":81")
			must(err, "listen")
			_, _, _ = told.ReadFrom(make([]byte, 9))
			c := &nftables.Conn{}
			c.DelTable(&nftables.Table{Name: "opsdesk_vpn_direct", Family: nftables.TableFamilyINet})
			must(c.Flush(), "take the rule away")
			say("the rule is away")
		}()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			say("SEEN by somebody from %s, who should not get here", c.RemoteAddr())
			_, _ = io.WriteString(c, "secret")
			_ = c.Close()
		}
	}
	ask := func() string {
		c, err := net.DialTimeout("tcp4", "172.17.0.1:5432", 3*time.Second)
		if err != nil {
			return err.Error()
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		b, _ := io.ReadAll(c)
		return string(b)
	}
	link, _ := netlink.LinkByName(lin.Adapter)
	must(netlink.RouteReplace(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: &net.IPNet{IP: net.IPv4(172, 17, 0, 1).To4(), Mask: net.CIDRMask(32, 32)}, Scope: netlink.SCOPE_LINK}), "route")
	say("SPY through the server: %s", ask())
	time.Sleep(20 * time.Second)
	w, _ := wgctrl.New()
	must(w.ConfigureDevice(lin.Adapter, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: mustKey(otherKey), UpdateOnly: true,
		AllowedIPs: []net.IPNet{{IP: net.IPv4(172, 17, 0, 1).To4(), Mask: net.CIDRMask(32, 32)}}}}}), "allowed")
	say("SPY directly: %s", ask())
	c, err := net.Dial("udp4", in[other]+":81")
	must(err, "tell")
	_, _ = c.Write([]byte("rule away"))
	time.Sleep(time.Second)
	say("SPY without the rule: %s", ask())
}
