package mesh

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"wintray/internal/vpn/wire"
)

// side is a real WireGuard tunnel inside this test, with a plan for its peers.
type side struct {
	t    *testing.T
	dev  *device.Device
	net  *netstack.Net
	key  Key
	port string
	plan Plan
}

func newSide(t *testing.T, address string) *side {
	t.Helper()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(address)}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	s := &side{t: t, net: stack, dev: device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))}
	copy(s.key[:], private.PublicKey().Bytes())
	free, err := net.ListenPacket("udp4", "127.0.0.1:0") // chosen here: on a computer without IPv6 the library does not know its own
	if err != nil {
		t.Fatal(err)
	}
	_, s.port, _ = net.SplitHostPort(free.LocalAddr().String())
	_ = free.Close()
	s.set("private_key=" + hex.EncodeToString(private.Bytes()) + "\nlisten_port=" + s.port + "\n")
	if err := s.dev.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.dev.Close)
	return s
}

func (s *side) set(text string) {
	s.t.Helper()
	if err := s.dev.IpcSet(text); err != nil {
		s.t.Fatalf("%v: %s", err, text)
	}
}

func (s *side) get() string {
	text, err := s.dev.IpcGet()
	if err != nil {
		s.t.Fatal(err)
	}
	return text
}

func (s *side) have() (out []Have) {
	for scan := bufio.NewScanner(strings.NewReader(s.get())); scan.Scan(); {
		name, value, _ := strings.Cut(scan.Text(), "=")
		if name == "public_key" {
			var h Have
			_, _ = hex.Decode(h.Key[:], []byte(value))
			out = append(out, h)
		}
		if len(out) == 0 {
			continue
		}
		h := &out[len(out)-1]
		switch n, _ := strconv.ParseInt(value, 10, 64); name {
		case "endpoint":
			h.Endpoint = netip.MustParseAddrPort(value)
		case "last_handshake_time_sec":
			if n > 0 {
				h.Handshake = time.Unix(n, 0)
			}
		case "rx_bytes":
			h.Received = uint64(n)
		case "allowed_ip":
			h.Routed = true
		}
	}
	return out
}

// look is what the engine of each system does every few seconds.
func (s *side) look(want []wire.Peer, now time.Time) []string {
	change, direct := s.plan.Look(want, s.have(), Key{}, now)
	for _, c := range change {
		text := "public_key=" + hex.EncodeToString(c.Key[:]) + "\n"
		if !c.Add {
			text += "update_only=true\n"
		}
		if c.Remove {
			text += "remove=true\n"
		}
		if c.Add || c.Route.IsValid() {
			text += "replace_allowed_ips=true\n"
		}
		if c.Endpoint.IsValid() {
			text += "endpoint=" + c.Endpoint.String() + "\n"
		}
		if c.Add {
			text += "persistent_keepalive_interval=25\n"
		}
		if c.Route.IsValid() {
			text += "allowed_ip=" + c.Route.String() + "/32\n"
		}
		s.set(text)
		if c.Say {
			who := "public_key=" + hex.EncodeToString(c.Key[:]) + "\nupdate_only=true\npersistent_keepalive_interval="
			s.set(who + "0\n")
			s.set(who + "25\n")
		}
	}
	return direct
}

// Two real tunnels that were only told of each other, without any server: they find each other on their own network although the
// address on the internet leads nowhere, and one talks to the other. When one goes, the other sends nothing there any more.
func TestTwoTunnelsFindEachOther(t *testing.T) {
	pc, nas := newSide(t, "10.8.0.2"), newSide(t, "10.8.0.3")
	told := func(s *side, address string) []wire.Peer {
		return []wire.Peer{{Address: address, PublicKey: text(s.key), Endpoint: "127.0.0.1:9", Local: "127.0.0.1:" + s.port}}
	}
	// The clock of the plan is set so that the turn of the network here begins now: that is time for three handshakes.
	ahead := time.Duration(30-time.Now().Unix()%30) * time.Second
	var there, back []string
	for end := time.Now().Add(20 * time.Second); len(there) == 0 || len(back) == 0; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("they did not find each other: %+v %+v", pc.have(), nas.have())
		}
		now := time.Now().Add(ahead)
		there, back = pc.look(told(nas, "10.8.0.3"), now), nas.look(told(pc, "10.8.0.2"), now)
	}
	if there[0] != "10.8.0.3" || back[0] != "10.8.0.2" {
		t.Fatalf("%v %v", there, back)
	}

	door, err := nas.net.ListenTCPAddrPort(netip.MustParseAddrPort("10.8.0.3:80"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		if c, err := door.Accept(); err == nil {
			_, _ = fmt.Fprint(c, "hello from the nas")
			_ = c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := pc.net.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.8.0.3:80"))
	if err != nil {
		t.Fatal(err)
	}
	if said, err := io.ReadAll(c); string(said) != "hello from the nas" {
		t.Fatalf("%q %v", said, err)
	}

	pc.look(told(nas, "10.8.0.3"), time.Now().Add(ahead))
	nas.dev.Close()
	if left := pc.look(told(nas, "10.8.0.3"), time.Now().Add(ahead+quiet+5*time.Second)); len(left) != 0 || len(pc.have()) != 0 {
		t.Errorf("it is gone, and its address still goes there: %v %+v", left, pc.have())
	}
}
