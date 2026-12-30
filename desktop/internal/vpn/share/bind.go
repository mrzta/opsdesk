package share

import (
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// bind is the link's socket. It is open at this PC's address inside the VPN and nowhere else.
type bind struct {
	at netip.AddrPort

	mu   sync.Mutex
	sock *net.UDPConn
}

const buffers = 7 << 20 // as WireGuard's own socket

type place struct{ netip.AddrPort }

func (p place) ClearSrc()           {}
func (p place) SrcToString() string { return "" }
func (p place) DstToString() string { return p.String() }
func (p place) DstToBytes() []byte  { b, _ := p.MarshalBinary(); return b }
func (p place) DstIP() netip.Addr   { return p.Addr() }
func (p place) SrcIP() netip.Addr   { return netip.Addr{} }

func (b *bind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sock != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	sock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(b.at))
	if err != nil { // Windows can keep ports for itself; the server learns this one from what comes
		sock, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(b.at.Addr(), 0)))
	}
	if err != nil {
		return nil, 0, err
	}
	// What the system gives by itself is less than one connection sends at once (window). What does not fit is lost, and a transfer then stood
	// still for seconds. The system can give less than this.
	_ = sock.SetReadBuffer(buffers)
	_ = sock.SetWriteBuffer(buffers)
	b.sock = sock
	read := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, from, err := sock.ReadFromUDPAddrPort(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0], eps[0] = n, place{netip.AddrPortFrom(from.Addr().Unmap(), from.Port())}
		return 1, nil
	}
	return []conn.ReceiveFunc{read}, uint16(sock.LocalAddr().(*net.UDPAddr).Port), nil //nolint:gosec // a port
}

func (b *bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sock == nil {
		return nil
	}
	err := b.sock.Close()
	b.sock = nil
	return err
}

func (b *bind) Send(bufs [][]byte, to conn.Endpoint) error {
	b.mu.Lock()
	sock := b.sock
	b.mu.Unlock()
	if sock == nil {
		return net.ErrClosed
	}
	for _, buf := range bufs {
		if _, err := sock.WriteToUDPAddrPort(buf, to.(place).AddrPort); err != nil {
			return err
		}
	}
	return nil
}

func (b *bind) ParseEndpoint(text string) (conn.Endpoint, error) {
	at, err := netip.ParseAddrPort(text)
	return place{at}, err
}

func (b *bind) SetMark(uint32) error { return nil }
func (b *bind) BatchSize() int       { return 1 }
