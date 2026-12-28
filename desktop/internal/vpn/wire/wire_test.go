package wire

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

const key = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="

func good() *Settings {
	return &Settings{Addresses: []string{"10.8.0.2/32"}, Allowed: []string{"10.8.0.0/24"}, DNS: []string{"10.8.0.1"},
		Check: "10.8.0.1:8090", Server: Place{Endpoint: "vpn.example.com:51820", PublicKey: key}}
}

func TestSettings(t *testing.T) {
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Settings){
		"no address":      func(s *Settings) { s.Addresses = nil },
		"address":         func(s *Settings) { s.Addresses = []string{"10.8.0.2; calc.exe"} },
		"huge address":    func(s *Settings) { s.Addresses = []string{"10.8.0.2/0"} },
		"loopback":        func(s *Settings) { s.Addresses = []string{"127.0.0.1/32"} },
		"key":             func(s *Settings) { s.Server.PublicKey = "abc" },
		"zero key":        func(s *Settings) { s.Server.PublicKey = strings.Repeat("A", 43) + "=" },
		"endpoint":        func(s *Settings) { s.Server.Endpoint = `\\server\share:51820` },
		"no port":         func(s *Settings) { s.Server.Endpoint = "vpn.example.com" },
		"next":            func(s *Settings) { s.Next = &Place{Endpoint: "x y:1", PublicKey: key} },
		"mtu":             func(s *Settings) { s.MTU = 9000 },
		"keepalive":       func(s *Settings) { s.Keepalive = -1 },
		"dns":             func(s *Settings) { s.DNS = []string{"dns.example.com"} },
		"many dns":        func(s *Settings) { s.DNS = strings.Fields("1.1.1.1 1.1.1.2 1.1.1.3 1.1.1.4 1.1.1.5") },
		"range":           func(s *Settings) { s.Allowed = []string{"10.8.0.7/24"} },
		"many ranges":     func(s *Settings) { s.Allowed = make([]string, 65) },
		"test is outside": func(s *Settings) { s.Check = "192.0.2.1:80" },
	} {
		s := good()
		change(s)
		if s.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if (*Settings)(nil).Validate() == nil {
		t.Error("nothing accepted")
	}
}

func TestMessages(t *testing.T) {
	ask := func(raw []byte) (Response, bool) {
		here, there := net.Pipe()
		called := false
		go Serve(there, func(Request) Response { called = true; return Response{PublicKey: key} })
		go here.Write(raw)
		var r Response
		if err := Read(here, &r); err != nil {
			t.Fatal(err)
		}
		return r, called
	}
	frame := func(text string) []byte {
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(text))), text...)
	}
	if r, called := ask(frame(`{"op":"status"}`)); !called || r.PublicKey != key {
		t.Fatal(r)
	}
	for _, bad := range [][]byte{
		binary.BigEndian.AppendUint32(nil, MaxMessage+1), // refused before a byte of it is read
		binary.BigEndian.AppendUint32(nil, 0),
		frame(`{"op":"status","command":"calc.exe"}`),
		frame(`{"op":"switch","settings":{"post_up":"calc.exe"}}`),
		frame(`{"op":"status"}{"op":"down"}`),
		frame(`nonsense`),
	} {
		if r, called := ask(bad); called || r.Error == "" {
			t.Errorf("%.60q accepted", bad)
		}
	}
	if Write(&bytes.Buffer{}, Response{Error: strings.Repeat("x", MaxMessage)}) == nil {
		t.Error("too large a message sent")
	}

	// Only one real person's account ever gets on the pipe's list.
	const me = "S-1-5-21-1-2-3-1001"
	if s, err := PipeSecurity(me); err != nil || strings.Count(s, "S-1-") != 1 || !strings.Contains(s, "(D;;GA;;;NU)") {
		t.Fatal(s, err)
	}
	for _, group := range []string{"S-1-1-0", "S-1-5-11", "S-1-5-32-545", "WD", "", me + ")(A;;GA;;;WD"} {
		if _, err := PipeSecurity(group); err == nil {
			t.Errorf("%q may use the pipe", group)
		}
	}
}

// testdata/code.txt is also what the Android app takes the certificate from (AppTest.kt).
func TestParseCode(t *testing.T) {
	data, err := os.ReadFile("testdata/code.txt")
	if err != nil {
		t.Fatal(err)
	}
	code := strings.TrimSpace(string(data))
	s, private, address, cert, err := ParseCode(" " + strings.ToLower(code[:90]) + "\r\n " + code[90:])
	if err != nil || private == s.PresharedKey || s.PresharedKey == s.Server.PublicKey || s.Server.Endpoint != "203.0.113.9:51820" ||
		s.Addresses[0] != "10.9.0.2/24" || s.DNS[0] != "10.9.0.1" || s.Full() || address != "https://10.9.0.1:8090" || len(cert) != 64 {
		t.Fatal(s, address, cert, err)
	}
	for _, bad := range []string{"", CodePrefix, code[:len(code)-1], code[8:], strings.Replace(code, code[20:22], "ZZ", 1)} {
		if _, _, _, _, err := ParseCode(bad); err == nil {
			t.Errorf("%.20q accepted", bad)
		}
	}
	if !IsCode(code[:30]) || IsCode("ABCD-EFGH-JKLM-NPQR") {
		t.Error("IsCode")
	}
}

func TestParseConf(t *testing.T) {
	conf := "\ufeff[Interface]\r\nPrivateKey = " + key + "\r\nAddress = 10.8.0.2\r\nDNS = 10.8.0.1, lan\r\n# note\r\n" +
		"[Peer]\r\nPublicKey = " + key + "\r\nAllowedIPs = 0.0.0.0/0, ::/0\r\nEndpoint = vpn.example.com:51820\r\nPersistentKeepalive = 25\r\n"
	s, private, err := ParseConf(conf)
	if err != nil || private != key || !s.Full() || s.Addresses[0] != "10.8.0.2/32" || len(s.DNS) != 1 {
		t.Fatal(s, err)
	}
	for _, bad := range []string{
		"", "hello",
		strings.Replace(conf, "[Peer]", "PostUp = calc.exe\r\n[Peer]", 1),
		strings.Replace(conf, "[Peer]", "Nonsense = 1\r\n[Peer]", 1),
		conf + "[Peer]\r\nPublicKey = " + key,
		conf + strings.Repeat("#", MaxMessage),
	} {
		if _, _, err := ParseConf(bad); err == nil {
			t.Errorf("%.40q accepted", bad)
		}
	}
}

// quarters is all of the internet in four pieces, noHome all of it but the private addresses, as many files have it.
var (
	quarters = strings.Fields("0.0.0.0/2 64.0.0.0/2 128.0.0.0/2 192.0.0.0/2")
	noHome   = strings.Fields("0.0.0.0/5 8.0.0.0/7 11.0.0.0/8 12.0.0.0/6 16.0.0.0/4 32.0.0.0/3 64.0.0.0/2 128.0.0.0/3 160.0.0.0/5 168.0.0.0/6 172.0.0.0/12 " +
		"172.32.0.0/11 172.64.0.0/10 172.128.0.0/9 173.0.0.0/8 174.0.0.0/7 176.0.0.0/4 192.0.0.0/9 192.128.0.0/11 192.160.0.0/13 192.169.0.0/16 " +
		"192.170.0.0/15 192.172.0.0/14 192.176.0.0/12 192.192.0.0/10 193.0.0.0/8 194.0.0.0/7 196.0.0.0/6 200.0.0.0/5 208.0.0.0/4")
)

func TestFullInPieces(t *testing.T) {
	without := func(list []string, x string) []string {
		return slices.DeleteFunc(slices.Clone(list), func(r string) bool { return r == x })
	}
	// All of it but the server's own address, 193.0.0.7.
	noServer := without(noHome, "193.0.0.0/8")
	for a, i := netip.MustParsePrefix("193.0.0.0/8"), 9; i <= 32; i++ {
		b := a.Masked().Addr().As4()
		if b[(i-1)/8] ^= 0x80 >> ((i - 1) % 8); netip.PrefixFrom(netip.AddrFrom4(b), i).Contains(netip.MustParseAddr("193.0.0.7")) {
			a, b = netip.PrefixFrom(netip.AddrFrom4(b), i), a.Addr().As4()
		} else {
			a = netip.PrefixFrom(a.Addr(), i)
		}
		noServer = append(noServer, netip.PrefixFrom(netip.AddrFrom4(b), i).String())
	}
	for name, c := range map[string]struct {
		allowed  []string
		endpoint string
		want     bool
	}{
		"one":                          {[]string{"0.0.0.0/0"}, "vpn.example.com:1", true},
		"halves":                       {[]string{"128.0.0.0/1", "0.0.0.0/1"}, "vpn.example.com:1", true},
		"quarters":                     {quarters, "vpn.example.com:1", true},
		"without private addresses":    {noHome, "vpn.example.com:1", true},
		"without the server's address": {noServer, "193.0.0.7:51820", true},
		"without another address":      {noServer, "193.0.0.8:51820", false},
		"three quarters":               {quarters[:3], "vpn.example.com:1", false},
		"a hole":                       {without(noHome, "192.169.0.0/16"), "vpn.example.com:1", false},
		"only IPv6":                    {[]string{"::/0"}, "vpn.example.com:1", false},
		"own networks":                 {[]string{"10.8.0.0/24"}, "vpn.example.com:1", false},
	} {
		s := Settings{Allowed: c.allowed, Server: Place{Endpoint: c.endpoint}}
		if s.Full() != c.want {
			t.Errorf("%s: %v", name, s.Full())
		}
	}
	// Private addresses that are left out are not in the tunnel, and more or less traffic is seen in any pieces.
	home, all, most := Settings{Allowed: noHome}, Settings{Allowed: []string{"0.0.0.0/0"}}, Settings{Allowed: quarters[:3]}
	if home.Inside("192.168.1.1") || !home.Inside("1.1.1.1") {
		t.Error("what is in the tunnel")
	}
	pieces := Settings{Allowed: quarters}
	if got := all.Wider(&pieces, &pieces); got != nil {
		t.Errorf("the same traffic is asked about: %v", got)
	}
	if got := most.Wider(&all, &all); !slices.Equal(got, []string{Less + "0.0.0.0/0"}) {
		t.Errorf("less traffic is not asked about: %v", got)
	}
}

func TestExitTakesOnlyPrivateNetworks(t *testing.T) {
	e := Exit{Name: "PIA", PublicKey: key, Endpoint: "203.0.113.9:1337", Address: "10.20.30.41", DNS: []string{"10.0.0.243"},
		Networks: []string{"10.8.0.0/24", "192.168.6.0/23", "172.16.0.0/12"}}
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, public := range []string{"8.0.0.0/8", "1.1.1.1/32", "0.0.0.0/0", "192.0.0.0/8", "172.0.0.0/8"} {
		e.Networks = []string{"10.8.0.0/24", public}
		if e.Validate() == nil {
			t.Errorf("%s goes to the server beside an exit node", public)
		}
	}
}

func TestWiderNilAgreed(t *testing.T) {
	s := good()
	got := s.Wider(nil, nil)
	if len(got) != 2 || got[0] != "10.8.0.0/24" || got[1] != "DNS 10.8.0.1" {
		t.Fatalf("Wider(nil) = %v", got)
	}
}
