package dnsfilter

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var (
	guest  = netip.MustParseAddr("127.0.0.1") // tests ask from here
	lenovo = netip.MustParseAddr("10.8.0.2")
	nas    = netip.MustParseAddr("10.8.0.3")
)

// upstream is the DNS server behind it: it answers everything with 192.0.2.53, and keeps what it was asked.
type upstream struct {
	mu    sync.Mutex
	asked []string
	size  dnsmessage.Class
	at    string
}

func (u *upstream) reply(text []byte) []byte {
	var m dnsmessage.Message
	if m.Unpack(text) != nil || len(m.Questions) != 1 {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.asked, u.size = append(u.asked, m.Questions[0].Name.String()), 0
	for _, a := range m.Additionals {
		u.size = a.Header.Class
	}
	m.Response, m.Additionals = true, nil
	m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 1}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 53}}}}
	out, _ := m.Pack()
	return out
}

func (u *upstream) names() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return strings.Join(u.asked, " ")
}

func start(t *testing.T) (*Filter, *upstream, net.PacketConn, net.Listener) {
	t.Helper()
	u, f := &upstream{}, New()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p, err := net.ListenPacket("udp", l.Addr().String())
	if err != nil {
		t.Skip(err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := p.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = p.WriteTo(u.reply(buf[:n]), from)
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if text, err := receive(c); err == nil {
				_ = send(c, u.reply(text))
			}
			_ = c.Close()
		}
	}()
	f.ask = func(int) string { return l.Addr().String() }
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go f.udp(front, 0)
	go f.tcp(stream, 0)
	t.Cleanup(func() { l.Close(); p.Close(); front.Close(); stream.Close() })
	return f, u, front, stream
}

func rules(may ...netip.Addr) *Rules {
	return &Rules{Ending: "Home.lab", Names: map[string]netip.Addr{"lenovo": lenovo, "nas": nas, "printer": netip.MustParseAddr("192.168.1.20")},
		May: map[netip.Addr]func(netip.Addr) bool{guest: func(to netip.Addr) bool {
			for _, ip := range may {
				if ip == to {
					return true
				}
			}
			return false
		}}}
}

func question(name string, tp dnsmessage.Type, more ...dnsmessage.Question) []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true}, Questions: append([]dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: tp, Class: dnsmessage.ClassINET}}, more...)}
	m.Additionals = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 65000}, Body: &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 8, Data: []byte("who asks")}}}}}
	out, _ := m.Pack()
	return out
}

func TestNamesThatADeviceMayNotKnow(t *testing.T) {
	f, u, front, stream := start(t)
	ask := func(network string, text []byte) string {
		t.Helper()
		at := front.LocalAddr().String()
		if network == "tcp" {
			at = stream.Addr().String()
		}
		c, err := net.Dial(network, at)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(700 * time.Millisecond))
		var got []byte
		if network == "tcp" {
			_ = send(c, text)
			got, err = receive(c)
		} else {
			_, _ = c.Write(text)
			got = make([]byte, 4096)
			var n int
			n, err = c.Read(got)
			got = got[:n]
		}
		if err != nil {
			return "nothing"
		}
		var m dnsmessage.Message
		if err := m.Unpack(got); err != nil || m.ID != 7 || !m.Response {
			t.Fatal(err, m)
		}
		if m.RCode == dnsmessage.RCodeNameError {
			return "no such name"
		}
		return "answer"
	}

	if got := ask("udp", question("example.com.", dnsmessage.TypeA)); got != "nothing" {
		t.Error("before there are rules:", got)
	}
	f.Set(rules(nas))
	for name, want := range map[string]string{
		"nas.home.lab.": "answer", "NAS.Home.LAB.": "answer", "nas.": "answer", "3.0.8.10.in-addr.arpa.": "answer",
		"lenovo.home.lab.": "no such name", "LeNoVo.hOmE.lAb.": "no such name", "lenovo.": "no such name", "2.0.8.10.in-addr.arpa.": "no such name",
		"printer.home.lab.": "no such name", "20.1.168.192.in-addr.arpa.": "no such name", "77.0.8.10.in-addr.arpa.": "no such name",
		"example.com.": "answer", "lenovo.example.com.": "answer", "nobody.home.lab.": "answer", "8.8.8.8.in-addr.arpa.": "answer",
		// Forms that dnsmasq reads as 10.8.0.2 as well.
		"02.0.8.10.in-addr.arpa.": "no such name", "258.0.8.10.in-addr.arpa.": "no such name", "9.2.0.8.10.in-addr.arpa.": "no such name", "0.8.10.in-addr.arpa.": "no such name",
		"+2.0.8.10.in-addr.arpa.": "no such name", "2.0.8.10.IN-ADDR.arpa.": "no such name",
	} {
		for _, network := range []string{"udp", "tcp"} {
			for _, tp := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeTXT} {
				if got := ask(network, question(name, tp)); got != want {
					t.Errorf("%s over %s: %s, not %s", name, network, got, want)
				}
			}
		}
	}
	if asked := strings.ToLower(u.names()); strings.Contains(asked, "lenovo.home") || strings.Contains(asked, "printer") || strings.Contains(asked, "lenovo. ") {
		t.Error("the DNS server was asked for a hidden name:", asked)
	}
	u.mu.Lock()
	if u.size == 0 || u.size > largest {
		t.Error("the size of the answers:", u.size)
	}
	u.mu.Unlock()
	// Two questions in one, an answer, and what is no question at all.
	second := dnsmessage.Question{Name: dnsmessage.MustNewName("lenovo.home.lab."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	response := question("example.com.", dnsmessage.TypeA)
	response[2] |= 0x80
	for what, text := range map[string][]byte{"two questions": question("example.com.", dnsmessage.TypeA, second), "an answer": response, "noise": []byte("hello there, this is no question"), "nothing": {0}} {
		if got := ask("udp", text); got != "nothing" {
			t.Errorf("%s: %s", what, got)
		}
	}
	// The next rules count at once, and a device without a rule is not answered here.
	f.Set(rules(lenovo))
	if a, b := ask("udp", question("lenovo.home.lab.", dnsmessage.TypeA)), ask("udp", question("nas.home.lab.", dnsmessage.TypeA)); a != "answer" || b != "no such name" {
		t.Error("new rules:", a, b)
	}
	f.Set(&Rules{Ending: "home.lab", Names: map[string]netip.Addr{}, May: map[netip.Addr]func(netip.Addr) bool{}})
	if got := ask("udp", question("example.com.", dnsmessage.TypeA)); got != "nothing" {
		t.Error("a device without a rule:", got)
	}
}

func TestItEndsAndBeginsAgain(t *testing.T) {
	f, tries := New(), 0
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		f.Run(ctx, func() netip.Addr { tries++; return netip.Addr{} }) // no VPN yet
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	stop()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("it does not end")
	}
	if tries != 1 {
		t.Error(tries)
	}
}

// One device can not take the places of the others.
func TestOneDeviceDoesNotStopTheOthers(t *testing.T) {
	f, other, n := New(), netip.MustParseAddr("10.8.0.9"), 0
	for f.take(guest, each) {
		n++
	}
	if n != each || !f.take(other, each) {
		t.Fatal(n, "places, and none for the next")
	}
	f.leave(other)
	for range n {
		f.leave(guest)
	}
	if len(f.busy) != 0 || f.all != 0 {
		t.Error("places are lost:", f.busy, f.all)
	}
}

// full is a socket that first has no file left for the next one.
type full struct {
	net.Listener
	net.PacketConn
	times int
}

func (f *full) fails() bool { f.times++; return f.times < 3 }

func (f *full) Accept() (net.Conn, error) {
	if f.fails() {
		return nil, syscall.EMFILE
	}
	return f.Listener.Accept()
}

func (f *full) ReadFrom(p []byte) (int, net.Addr, error) {
	if f.fails() {
		return 0, nil, syscall.ENOBUFS
	}
	return f.PacketConn.ReadFrom(p)
}

func (f *full) Close() error { return nil }

// A bad moment passes, and a question that breaks something ends nothing but itself.
func TestItGoesOn(t *testing.T) {
	f, _, _, _ := start(t)
	l, err1 := net.Listen("tcp", "127.0.0.1:0")
	p, err2 := net.ListenPacket("udp", "127.0.0.1:0")
	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	defer p.Close()
	go f.tcp(&full{Listener: l}, 0)
	go f.udp(&full{PacketConn: p}, 0)
	for _, good := range []bool{false, true} {
		if f.Set(rules(nas)); !good {
			f.Set(&Rules{Names: map[string]netip.Addr{"nas": nas}, May: map[netip.Addr]func(netip.Addr) bool{guest: func(netip.Addr) bool { panic("a mistake in here") }}})
		}
		for _, at := range []net.Addr{l.Addr(), p.LocalAddr()} {
			c, err := net.Dial(at.Network(), at.String())
			if err != nil {
				t.Fatal(err)
			}
			_ = c.SetDeadline(time.Now().Add(time.Second))
			if text := question("nas.", dnsmessage.TypeA); at.Network() == "tcp" {
				_ = send(c, text)
			} else {
				_, _ = c.Write(text)
			}
			if n, _ := c.Read(make([]byte, 512)); (n > 0) != good {
				t.Errorf("%s: %d bytes, good: %v", at.Network(), n, good)
			}
			_ = c.Close()
		}
	}
	for range 100 { // the last one is given back just after its answer
		f.mu.Lock()
		left := f.all
		f.mu.Unlock()
		if left == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("places are not given back")
}
