package ui

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"wintray/internal/core"
	"wintray/internal/vpn/wire"
)

// atServer is what the test's server knows of this PC besides its connection: the network it offers, and its exit node.
type atServer struct {
	mu       sync.Mutex
	lan      map[string]any
	exit     string // chosen on the web page; this PC takes it over
	direct   string
	networks []string
	names    []core.Name
	ending   string
	node     *device.Device
}

var thisPC = &atServer{lan: map[string]any{"state": "off", "net": "", "key": ""}}

func (a *atServer) me() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	me := map[string]any{"device": "pc", "scope": "device", "can_set_exit": true, "lan": maps.Clone(a.lan), "exit": a.exit, "direct_exit": a.direct, "networks": a.networks, "names": a.names, "ending": a.ending}
	if a.exit+a.direct != "" {
		me["choices"], me["direct"] = []string{"Testland"}, []string{"Testland"}
	}
	return me
}

func (a *atServer) offer(network, key string) map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case network == "":
		a.lan = map[string]any{"state": "off", "net": "", "key": ""}
	case a.lan["net"] != network || a.lan["key"] != key:
		a.lan = map[string]any{"state": "asked", "net": network, "key": key}
	}
	return maps.Clone(a.lan)
}

func (a *atServer) state() any {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lan["state"]
}

func pair() (*ecdh.PrivateKey, string) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return k, base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

func hexKey(text string) string {
	raw, _ := base64.StdEncoding.DecodeString(text)
	return hex.EncodeToString(raw)
}

// connect is the exit node: a WireGuard server on this machine for the key that the PC made. Behind it is no internet.
func (a *atServer) connect(at, network, name, key string) *wire.Exit {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.node != nil {
		a.node.Close()
	}
	own, public := pair()
	behind, _, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.90.0.1")}, nil, 1420)
	if err != nil {
		panic(err)
	}
	a.node = device.NewDevice(behind, conn.NewStdNetBind(), device.NewLogger(device.LogLevelError, "exit: "))
	if err := a.node.IpcSet("private_key=" + hex.EncodeToString(own.Bytes()) + "\nlisten_port=0\npublic_key=" + hexKey(key) + "\nallowed_ip=10.90.0.2/32\n"); err != nil {
		panic(err)
	}
	if err := a.node.Up(); err != nil {
		panic(err)
	}
	state, _ := a.node.IpcGet()
	port := 0
	for line := range strings.Lines(state) {
		_, _ = fmt.Sscanf(line, "listen_port=%d", &port)
	}
	a.exit, a.direct, a.networks = "", name, []string{network}
	return &wire.Exit{Name: name, PublicKey: public, Endpoint: fmt.Sprintf("%s:%d", at, port), Address: "10.90.0.2", DNS: []string{"10.90.0.1"}, Networks: a.networks}
}

// over is WireGuard inside the VPN: its socket is the server's there.
type over struct {
	net.PacketConn
	open func() (net.PacketConn, error)
}

func (o *over) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	c, err := o.open()
	if err != nil {
		return nil, 0, err
	}
	o.PacketConn = c
	return []conn.ReceiveFunc{func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, from, err := c.ReadFrom(bufs[0])
		if err != nil {
			return 0, net.ErrClosed
		}
		sizes[0], eps[0] = n, &conn.StdNetEndpoint{AddrPort: from.(*net.UDPAddr).AddrPort()}
		return 1, nil
	}}, port, nil
}

func (o *over) Close() error {
	if o.PacketConn == nil {
		return nil
	}
	return o.PacketConn.Close()
}
func (o *over) Send(bufs [][]byte, to conn.Endpoint) error {
	for _, b := range bufs {
		if _, err := o.WriteTo(b, net.UDPAddrFromAddrPort(to.(*conn.StdNetEndpoint).AddrPort)); err != nil {
			return err
		}
	}
	return nil
}
func (o *over) ParseEndpoint(s string) (conn.Endpoint, error) {
	at, err := netip.ParseAddrPort(s)
	return &conn.StdNetEndpoint{AddrPort: at}, err
}
func (o *over) SetMark(uint32) error { return nil }
func (o *over) BatchSize() int       { return 1 }

// allow is the admin's yes: the server's side of the way to the shared network. What comes back is another device of the VPN.
func (a *atServer) allow(t *testing.T, inside *netstack.Net, server string) (phone *netstack.Net, end func()) {
	t.Helper()
	const port = 51901
	own, public := pair()
	card, phone, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("198.18.240.5")}, nil, 1340)
	if err != nil {
		t.Fatal(err)
	}
	at := netip.AddrPortFrom(netip.MustParseAddr(server), port)
	d := device.NewDevice(card, &over{open: func() (net.PacketConn, error) { return inside.ListenUDPAddrPort(at) }}, device.NewLogger(device.LogLevelError, "link: "))
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := d.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=0.0.0.0/0\n", hex.EncodeToString(own.Bytes()), port, hexKey(a.lan["key"].(string)))); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	a.lan["state"], a.lan["public_key"], a.lan["endpoint"], a.lan["address"] = "on", public, at.String(), "198.18.240.6"
	return phone, d.Close
}

// echo says back what it is sent, on TCP and UDP.
const echo = `package main

import (
	"io"
	"net"
)

func main() {
	u, err := net.ListenPacket("udp4", ":7000")
	if err != nil {
		panic(err)
	}
	go func() {
		b := make([]byte, 2000)
		for {
			if n, from, err := u.ReadFrom(b); err == nil {
				u.WriteTo(b[:n], from)
			}
		}
	}()
	l, err := net.Listen("tcp4", ":7000")
	if err != nil {
		panic(err)
	}
	for {
		if c, err := l.Accept(); err == nil {
			go func() { io.Copy(c, c); c.Close() }()
		}
	}
}
`

func runs(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// aDevice is a container that answers, on a network that only it and this machine are on. It is made before any VPN: it is downloaded.
func aDevice(t *testing.T) (there string) {
	t.Helper()
	run := func(name string, args ...string) string { t.Helper(); return runs(t, name, args...) }
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "echo.go"), []byte(echo), 0o600); err != nil {
		t.Fatal(err)
	}
	run("go", "build", "-o", filepath.Join(dir, "echo.exe"), filepath.Join(dir, "echo.go"))
	for start := time.Now(); exec.Command("docker", "info").Run() != nil && time.Since(start) < 3*time.Minute; time.Sleep(3 * time.Second) {
		_ = exec.Command("net", "start", "docker").Run() // on a fresh machine it can still be on its way
	}
	image := "mcr.microsoft.com/windows/nanoserver:ltsc2025"
	if strings.Contains(run("docker", "info", "--format", "{{.KernelVersion}}"), "20348") {
		image = "mcr.microsoft.com/windows/nanoserver:ltsc2022"
	}
	for range 3 {
		if exec.Command("docker", "pull", "-q", image).Run() == nil {
			break
		}
		time.Sleep(5 * time.Second)
	}
	run("icacls", dir, "/grant", "*S-1-1-0:(OI)(CI)RX", "/T")
	run("docker", "run", "-d", "--rm", "--name", "opsdesk-lan", "--user", "ContainerAdministrator", "-v", dir+":C:\\echo", image, "C:\\echo\\echo.exe")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", "opsdesk-lan").Run() })
	return run("docker", "inspect", "-f", "{{.NetworkSettings.Networks.nat.IPAddress}}", "opsdesk-lan")
}

// joinNetwork makes this machine take the network of that device, which is its router too, for its home network. The internet still
// goes over the machine's own card.
func joinNetwork(t *testing.T, there string) (network, here string, leave func()) {
	t.Helper()
	to := netip.MustParseAddr(there)
	cards, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	card := 0
	for _, c := range cards {
		list, _ := c.Addrs()
		for _, a := range list {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Contains(to) {
				network, here, card = p.Masked().String(), p.Addr().String(), c.Index
			}
		}
	}
	if card == 0 {
		t.Fatalf("this machine is not on the network of %s", there)
	}
	runs(t, "powershell", "-NoProfile", "-Command", fmt.Sprintf("$ErrorActionPreference='Stop'; Set-NetIPInterface -InterfaceIndex %d -AddressFamily IPv4 -InterfaceMetric 1; "+
		"New-NetRoute -PolicyStore ActiveStore -DestinationPrefix 0.0.0.0/0 -InterfaceIndex %d -NextHop %s -RouteMetric 9000", card, card, there))
	return network, here, func() {
		runs(t, "powershell", "-NoProfile", "-Command", fmt.Sprintf("Remove-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceIndex %d -Confirm:$false", card))
	}
}

// says is whether what is sent there comes back. dial is this PC's own, or that of another device in the VPN.
func says(dial func(ctx context.Context, network, address string) (net.Conn, error), network, address string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := dial(ctx, network, address)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	text := strings.Repeat("0123456789", 100)
	if network == "tcp4" {
		text = strings.Repeat(text, 1000)
	}
	go func() { _, _ = io.WriteString(c, text) }()
	got := make([]byte, len(text))
	if _, err = io.ReadFull(c, got); err == nil && string(got) != text {
		err = fmt.Errorf("something else came back")
	}
	return err
}
