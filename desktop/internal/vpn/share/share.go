// Package share lets other devices of the VPN reach the network that this PC is on. The server sends what is for that network
// through a link of its own inside the VPN; here it ends in a small network stack in this program, which opens the same
// connection from this PC. So Windows forwards nothing, no route or address translation is added, and nothing but that one
// network can be reached: not the internet, not this PC itself, and no other network that it is on.
//
// A PC that is an exit node does the same for the internet: what other devices send there leaves from this PC's own connection.
// Then only addresses on the internet can be reached: no network at home or at work, and not this PC.
package share

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"wintray/internal/safe"
)

const (
	mtu      = 1200      // fits into the VPN also when that runs through an exit node, so nothing is cut in pieces
	most     = 256       // connections at a time
	mostOut  = 2048      // for an exit node: a browser alone opens dozens
	window   = 256 << 10 // of one, each way
	pings    = 16
	dialTime = 10 * time.Second
	udpIdle  = 2 * time.Minute
)

// Link is this PC's side of it.
type Link struct {
	Private string         // this PC's key for the link
	Peer    string         // the server's
	Here    netip.Addr     // this PC inside the VPN
	Server  netip.AddrPort // the server inside the VPN, and the link's port: the same on both sides
	Address netip.Addr     // this PC on the link; the server has the one before it
	Net     netip.Prefix   // the network that is shared; not valid: none
	Exit    bool           // this PC is an exit node: the internet of other devices leaves here
}

// World is what this PC can do on its network.
type World struct {
	Home func() Home
	Ping func(from, to netip.Addr) bool // does it answer?
	Logf func(format string, a ...any)

	// Control, if there is one, prepares each connection to the shared network before it is made. Out does that for one to the
	// internet, for an exit node.
	Control func(network, address string, c syscall.RawConn) error
	Out     func(network, address string, c syscall.RawConn) error
}

// notInternet are the addresses that an exit node does not carry: they are somebody's own network, or nobody's.
var notInternet = func() (all []netip.Prefix) {
	for _, n := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
		"192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"} {
		all = append(all, netip.MustParsePrefix(n))
	}
	return all
}()

// anywhere is what a connection of an exit node leaves from: the address that this PC has for it.
var anywhere = netip.IPv4Unspecified()

// Home is where this PC is now.
type Home struct {
	Own    netip.Addr     // its address on the network that it is on
	Mine   []netip.Addr   // all of its addresses
	Others []netip.Prefix // the networks of all its cards
}

// Share is a link that is up.
type Share struct {
	link  Link
	world World
	dev   *device.Device
	path  *path
	room  chan struct{}
	pings chan struct{}
	ctx   context.Context
	stop  context.CancelFunc
}

// Start brings the link up.
func Start(l Link, w World) (*Share, error) {
	private, err1 := base64.StdEncoding.DecodeString(l.Private)
	peer, err2 := base64.StdEncoding.DecodeString(l.Peer)
	if err := errors.Join(err1, err2); err != nil || len(private) != 32 || len(peer) != 32 {
		return nil, errors.New("the keys of the shared network are not valid")
	}
	if l.Net.IsValid() && (l.Net != l.Net.Masked() || !l.Net.Addr().Is4()) || !l.Net.IsValid() && !l.Exit || !l.Address.Is4() || !l.Here.Is4() {
		return nil, errors.New("the addresses of the shared network are not valid")
	}
	room := most
	if l.Exit {
		room = mostOut
	}
	s := &Share{link: l, world: w, room: make(chan struct{}, room), pings: make(chan struct{}, pings)}
	s.ctx, s.stop = context.WithCancel(context.Background())
	var err error
	if s.path, err = s.newPath(); err != nil {
		return nil, err
	}
	log := &device.Logger{Verbosef: device.DiscardLogf, Errorf: func(format string, a ...any) { w.Logf("shared network: "+format, a...) }}
	s.dev = device.NewDevice(s.path, &bind{at: netip.AddrPortFrom(l.Here, l.Server.Port())}, log)
	// Only the server's own end of the link may send here, and only answers to it leave.
	err = s.dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nendpoint=%s\npersistent_keepalive_interval=20\nallowed_ip=%s/32\n",
		hex.EncodeToString(private), l.Server.Port(), hex.EncodeToString(peer), l.Server, l.Address.Prev()))
	if err == nil {
		err = s.dev.Up()
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Close ends it, with every connection through it.
func (s *Share) Close() {
	s.stop()
	s.dev.Close() // and with it the path
}

// Handshake is when the server was last heard, or the zero time.
func (s *Share) Handshake() time.Time {
	text, err := s.dev.IpcGet()
	if err != nil {
		return time.Time{}
	}
	for line := range strings.Lines(text) {
		if sec, ok := strings.CutPrefix(strings.TrimSpace(line), "last_handshake_time_sec="); ok {
			if n, err := strconv.ParseInt(sec, 10, 64); err == nil && n > 0 {
				return time.Unix(n, 0)
			}
		}
	}
	return time.Time{}
}

// from is this PC's own address on the shared network, for a connection to that address there; not ok: it may not be reached.
func (s *Share) from(to netip.Addr) (own netip.Addr, ok bool) {
	n := s.link.Net
	if !n.IsValid() || !n.Contains(to) {
		return anywhere, s.out(to)
	}
	last := n.Addr().As4()
	for i := range 32 - n.Bits() {
		last[3-i/8] |= 1 << (i % 8)
	}
	if !n.Contains(to) || to == n.Addr() || to == netip.AddrFrom4(last) {
		return own, false
	}
	h := s.world.Home()
	if !h.Own.IsValid() || !n.Contains(h.Own) { // this PC is elsewhere now, and "to" could be anybody
		return own, false
	}
	another := func(o netip.Prefix) bool { return o.Bits() > n.Bits() && o.Contains(to) } // a smaller network behind another card
	if slices.Contains(h.Mine, to) || slices.ContainsFunc(h.Others, another) {
		return own, false
	}
	return h.Own, true
}

// out is whether an address is on the internet, and this PC an exit node for it.
func (s *Share) out(to netip.Addr) bool {
	if !s.link.Exit || !to.Is4() || slices.ContainsFunc(notInternet, func(n netip.Prefix) bool { return n.Contains(to) }) {
		return false
	}
	h := s.world.Home()
	return !slices.Contains(h.Mine, to) && !slices.ContainsFunc(h.Others, func(o netip.Prefix) bool { return o.Contains(to) })
}

// dial connects from this PC's address on the shared network, or for an exit node from the one it has for the internet. A test puts a
// network of its own here.
var dial = func(ctx context.Context, w World, from net.Addr, to netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{Timeout: dialTime, LocalAddr: from, Control: w.Control}
	if w.Out != nil && isAnywhere(from) {
		d.Control = w.Out
	}
	return d.DialContext(ctx, from.Network()+"4", to.String())
}

func where(id stack.TransportEndpointID) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4(id.LocalAddress.As4()), id.LocalPort)
}

func (s *Share) enter() bool {
	select {
	case s.room <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *Share) tcp(r *tcp.ForwarderRequest) {
	defer safe.Recover(s.world.Logf, "shared network, tcp")
	to := where(r.ID())
	own, ok := s.from(to.Addr())
	if !ok || !s.enter() {
		r.Complete(true)
		return
	}
	defer func() { <-s.room }()
	out, err := dial(s.ctx, s.world, net.TCPAddrFromAddrPort(netip.AddrPortFrom(own, 0)), to)
	if err != nil {
		r.Complete(true) // refused here is refused there
		return
	}
	defer out.Close()
	var wake waiter.Queue
	ep, fault := r.CreateEndpoint(&wake)
	r.Complete(fault != nil)
	if fault != nil {
		return
	}
	in := gonet.NewTCPConn(&wake, ep)
	defer in.Close()
	defer context.AfterFunc(s.ctx, func() { _, _ = in.Close(), out.Close() })()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(out, in)
		if c, ok := out.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
	}()
	_, _ = io.Copy(in, out)
	_ = in.CloseWrite()
	<-done
}

func (s *Share) udp(r *udp.ForwarderRequest) {
	defer safe.Recover(s.world.Logf, "shared network, udp")
	to := where(r.ID())
	own, ok := s.from(to.Addr())
	if !ok || !s.enter() {
		return
	}
	var wake waiter.Queue
	ep, fault := r.CreateEndpoint(&wake)
	if fault != nil {
		<-s.room
		return
	}
	in := gonet.NewUDPConn(&wake, ep)
	out, err := dial(s.ctx, s.world, net.UDPAddrFromAddrPort(netip.AddrPortFrom(own, 0)), to)
	if err != nil {
		_ = in.Close()
		<-s.room
		return
	}
	go func() {
		defer func() { <-s.room }()
		defer safe.Recover(s.world.Logf, "shared network, udp")
		defer context.AfterFunc(s.ctx, func() { _, _ = in.Close(), out.Close() })()
		var both sync.WaitGroup
		both.Go(func() { pass(out, in) })
		both.Go(func() { pass(in, out) })
		both.Wait()
	}()
}

// pass sends on what comes, until both have been quiet for a while.
func pass(to, from net.Conn) {
	defer to.Close()
	buf := make([]byte, 64<<10)
	for {
		_ = from.SetReadDeadline(time.Now().Add(udpIdle))
		n, err := from.Read(buf)
		if err != nil {
			return
		}
		_ = to.SetReadDeadline(time.Now().Add(udpIdle))
		if _, err := to.Write(buf[:n]); err != nil {
			return
		}
	}
}

// path is the network card of the link: what the server sends goes into the stack, and its answers come out.
type path struct {
	share  *Share
	ep     *channel.Endpoint
	stack  *stack.Stack
	events chan tun.Event
	out    chan []byte
	gone   chan struct{}
	once   sync.Once
}

func (s *Share) newPath() (*path, error) {
	p := &path{share: s, ep: channel.New(1024, mtu, ""), events: make(chan tun.Event, 1), out: make(chan []byte, 1024), gone: make(chan struct{})}
	p.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	take, give := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: window, Max: window}, tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: window, Max: window}
	for _, fault := range []tcpip.Error{
		p.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack),
		p.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &take),
		p.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &give),
		p.stack.CreateNIC(1, p.ep),
		p.stack.SetPromiscuousMode(1, true), // it stands for every address of the shared network
		p.stack.SetSpoofing(1, true),
	} {
		if fault != nil {
			return nil, errors.New("the shared network could not start: " + fault.String())
		}
	}
	p.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	p.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(p.stack, 0, cap(s.room), s.tcp).HandlePacket)
	p.stack.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(p.stack, s.udp).HandlePacket)
	p.events <- tun.EventUp
	go func() {
		defer safe.Recover(s.world.Logf, "shared network, answers")
		for {
			pkt := p.ep.ReadContext(s.ctx)
			if pkt == nil {
				return
			}
			data := pkt.ToView().ToSlice()
			pkt.DecRef()
			p.answer(data)
		}
	}()
	return p, nil
}

func (p *path) answer(packet []byte) {
	select {
	case p.out <- packet:
	case <-p.gone:
	}
}

// Write takes what the server sent. What is not for the shared network ends here.
func (p *path) Write(packets [][]byte, offset int) (int, error) {
	for _, b := range packets {
		h := header.IPv4(b[offset:])
		if len(h) < header.IPv4MinimumSize || !h.IsValid(len(h)) {
			continue
		}
		to := netip.AddrFrom4(h.DestinationAddress().As4())
		own, ok := p.share.from(to)
		if !ok {
			continue
		}
		switch h.TransportProtocol() {
		case header.TCPProtocolNumber, header.UDPProtocolNumber:
			p.ep.InjectInbound(header.IPv4ProtocolNumber, stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(h)}))
		case header.ICMPv4ProtocolNumber:
			p.ping(slices.Clone(h), own, to)
		}
	}
	return len(packets), nil
}

// ping asks the device itself, and answers only when that did.
func (p *path) ping(h header.IPv4, own, to netip.Addr) {
	icmp := header.ICMPv4(h.Payload())
	if len(icmp) < header.ICMPv4MinimumSize || icmp.Type() != header.ICMPv4Echo || h.More() || h.FragmentOffset() != 0 {
		return
	}
	select {
	case p.share.pings <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-p.share.pings }()
		defer safe.Recover(p.share.world.Logf, "shared network, ping")
		if !p.share.world.Ping(own, to) {
			return
		}
		from := h.SourceAddress()
		h.SetSourceAddress(h.DestinationAddress())
		h.SetDestinationAddress(from)
		h.SetTTL(64)
		h.SetChecksum(0)
		h.SetChecksum(^h.CalculateChecksum())
		icmp.SetType(header.ICMPv4EchoReply)
		icmp.SetChecksum(0)
		icmp.SetChecksum(header.ICMPv4Checksum(icmp, 0))
		p.answer(h)
	}()
}

func (p *path) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case packet := <-p.out:
		sizes[0] = copy(bufs[0][offset:], packet)
		return 1, nil
	case <-p.gone:
		return 0, os.ErrClosed
	}
}

func (p *path) Close() error {
	p.once.Do(func() {
		p.share.stop()
		close(p.gone)
		close(p.events)
		p.stack.Close()
		p.ep.Close()
	})
	return nil
}

func (p *path) Name() (string, error)    { return "share", nil }
func (p *path) File() *os.File           { return nil }
func (p *path) Events() <-chan tun.Event { return p.events }
func (p *path) MTU() (int, error)        { return mtu, nil }
func (p *path) BatchSize() int           { return 1 }

func isAnywhere(from net.Addr) bool {
	switch a := from.(type) {
	case *net.TCPAddr:
		return a.IP.IsUnspecified()
	case *net.UDPAddr:
		return a.IP.IsUnspecified()
	}
	return false
}
