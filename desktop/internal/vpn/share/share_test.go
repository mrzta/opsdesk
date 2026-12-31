package share

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func newKey(t *testing.T) (private, public []byte) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.Bytes(), k.PublicKey().Bytes()
}

// TestShare: a device of the VPN reaches the shared network through this PC, and nothing else.
func TestShare(t *testing.T) {
	const pc, there, lan = "192.0.2.5", "192.0.2.9", "192.0.2.0/24"
	log := func(format string, a ...any) { t.Logf(format, a...) }

	// The network: whoever is dialled is one listener here; what was dialled is written down.
	tcpAt, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpAt.Close()
	go func() {
		for {
			c, err := tcpAt.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	udpAt, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpAt.Close()
	go func() {
		b := make([]byte, 2000)
		for {
			n, from, err := udpAt.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = udpAt.WriteTo(b[:n], from)
		}
	}()
	var mu sync.Mutex
	var dialled []string
	home := Home{Own: netip.MustParseAddr(pc), Mine: []netip.Addr{netip.MustParseAddr(pc), netip.MustParseAddr("10.0.0.7"), netip.MustParseAddr("192.0.2.65")},
		Others: []netip.Prefix{netip.MustParsePrefix(lan), netip.MustParsePrefix("192.0.2.64/28")}} // the last is of virtual machines on this PC
	real := dial
	defer func() { dial = real }()
	dial = func(ctx context.Context, _ World, from net.Addr, to netip.AddrPort) (net.Conn, error) {
		mu.Lock()
		dialled = append(dialled, fmt.Sprintf("%s %s>%s", from.Network(), from, to))
		mu.Unlock()
		at := tcpAt.Addr().String()
		if from.Network() == "udp" {
			at = udpAt.LocalAddr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, from.Network(), at)
	}

	// The server.
	free, err := net.ListenPacket("udp4", "127.0.0.2:0")
	if err != nil {
		t.Skip("no second address on this machine: ", err)
	}
	port := free.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	free.Close()
	pcKey, pcPublic := newKey(t)
	serverKey, serverPublic := newKey(t)
	card, vpn, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("198.18.240.1")}, nil, mtu)
	if err != nil {
		t.Fatal(err)
	}
	server := device.NewDevice(card, &bind{at: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), port)}, device.NewLogger(device.LogLevelError, "server "))
	defer server.Close()
	if err := server.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=0.0.0.0/0\n", hex.EncodeToString(serverKey), port, hex.EncodeToString(pcPublic))); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	s, err := Start(Link{
		Private: base64.StdEncoding.EncodeToString(pcKey), Peer: base64.StdEncoding.EncodeToString(serverPublic),
		Here: netip.MustParseAddr("127.0.0.1"), Server: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), port),
		Address: netip.MustParseAddr("198.18.240.2"), Net: netip.MustParsePrefix(lan),
	}, World{
		Home: func() Home { mu.Lock(); defer mu.Unlock(); return home },
		Ping: func(from, to netip.Addr) bool { return from.String() == pc && to.String() == there },
		Logf: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	reach := func(network, to string) error {
		ctx, stop := context.WithTimeout(t.Context(), 4*time.Second)
		defer stop()
		c, err := vpn.DialContext(ctx, network, to)
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		text := strings.Repeat("hello ", 200)
		if network == "tcp4" {
			text = strings.Repeat(text, 500) // many packets both ways
		}
		go func() { _, _ = io.WriteString(c, text) }()
		b := make([]byte, len(text))
		if _, err := io.ReadFull(c, b); err != nil {
			return err
		}
		if string(b) != text {
			t.Errorf("%s %s: what came back is not what was sent", network, to)
		}
		return nil
	}
	for _, network := range []string{"tcp4", "udp4"} {
		if err := reach(network, there+":80"); err != nil {
			t.Fatalf("%s to the shared network: %v", network, err)
		}
	}
	if s.Handshake().IsZero() {
		t.Error("no handshake is known")
	}
	ping := func(to string) bool {
		c, err := vpn.Dial("ping4", to)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(700 * time.Millisecond))
		_, _ = c.Write([]byte{8, 0, 0, 0, 0, 1, 0, 1, 'h', 'i'})
		b := make([]byte, 100)
		n, err := c.Read(b)
		return err == nil && n > 0 && b[0] == 0
	}
	if !ping(there) {
		t.Error("a device that is there does not answer a ping")
	}
	if ping("192.0.2.77") {
		t.Error("a device that is not there answers a ping")
	}
	mu.Lock()
	if want := []string{"tcp " + pc + ":0>" + there + ":80", "udp " + pc + ":0>" + there + ":80"}; strings.Join(dialled, "|") != strings.Join(want, "|") {
		t.Errorf("dialled %q", dialled)
	}
	dialled = nil
	mu.Unlock()

	// Not the internet, not another network of this PC, not this PC itself, not everybody at once.
	var wait sync.WaitGroup
	for _, to := range []string{"9.9.9.9:80", "10.0.0.8:80", "127.0.0.1:80", pc + ":445", "10.0.0.7:445", "192.0.2.0:80", "192.0.2.70:80", "192.0.2.255:80", "224.0.0.251:5353"} {
		for _, network := range []string{"tcp4", "udp4"} {
			wait.Go(func() {
				if reach(network, to) == nil {
					t.Errorf("%s reached %s", network, to)
				}
			})
		}
	}
	wait.Wait()
	// This PC went to another network: 192.0.2.9 could be anybody now.
	mu.Lock()
	home.Own = netip.MustParseAddr("10.0.0.7")
	mu.Unlock()
	if reach("tcp4", there+":80") == nil {
		t.Error("the network is still shared after this PC left it")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(dialled) > 0 {
		t.Errorf("dialled %q", dialled)
	}
}

var _ conn.Bind = (*bind)(nil)

// An exit node carries the internet, and nothing that is somebody's own network.
func TestAnExitNodeReachesOnlyTheInternet(t *testing.T) {
	home := Home{Own: netip.MustParseAddr("192.168.1.5"), Mine: []netip.Addr{netip.MustParseAddr("192.168.1.5"), netip.MustParseAddr("203.0.114.7")},
		Others: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("203.0.114.0/29")}}
	s := &Share{link: Link{Exit: true}, world: World{Home: func() Home { return home }}}
	for _, to := range []string{"9.9.9.9", "1.1.1.1", "203.0.115.1"} {
		if own, ok := s.from(netip.MustParseAddr(to)); !ok || own != anywhere {
			t.Errorf("%s is not reached", to)
		}
	}
	for _, to := range []string{"192.168.1.9", "10.8.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1", "198.18.240.1", "224.0.0.251", "255.255.255.255",
		"203.0.114.7", "203.0.114.1", "0.0.0.0"} {
		if _, ok := s.from(netip.MustParseAddr(to)); ok {
			t.Errorf("%s is reached", to)
		}
	}
	// With a network that it shares too, that one goes as before, from this PC's address there.
	s.link.Net = netip.MustParsePrefix("192.168.1.0/24")
	if own, ok := s.from(netip.MustParseAddr("192.168.1.9")); !ok || own != home.Own {
		t.Errorf("the shared network: %v %v", own, ok)
	}
	if _, ok := s.from(netip.MustParseAddr("9.9.9.9")); !ok {
		t.Error("the internet beside a shared network")
	}
	// One that is no exit node carries none of it.
	s.link.Exit = false
	if _, ok := s.from(netip.MustParseAddr("9.9.9.9")); ok {
		t.Error("the internet without being an exit node")
	}
	if _, err := Start(Link{Address: netip.MustParseAddr("198.18.240.2"), Here: netip.MustParseAddr("10.8.0.2")}, World{}); err == nil {
		t.Error("a link for nothing starts")
	}
}
