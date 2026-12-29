package root

import (
	"encoding/binary"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
)

// testDNS answers over UDP and TCP with what reply makes of a question, and has the call ask there.
func testDNS(t *testing.T, c *Call, reply func(query []byte, tcp bool) [][]byte) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u, err := net.ListenPacket("udp", l.Addr().String())
	if err != nil {
		t.Skip(err) // that port was taken
	}
	t.Cleanup(func() { _, _ = l.Close(), u.Close() })
	c.DNSPort = l.Addr().(*net.TCPAddr).Port
	go func() {
		for q := make([]byte, 512); ; {
			n, from, err := u.ReadFrom(q)
			if err != nil {
				return
			}
			for _, m := range reply(q[:n], false) {
				_, _ = u.WriteTo(m, from)
			}
		}
	}()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			q := make([]byte, 512)
			n, _ := conn.Read(q)
			for _, m := range reply(q[2:n], true) {
				_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...)) //nolint:gosec // short
			}
			_ = conn.Close()
		}
	}()
}

func TestAskDNS(t *testing.T) {
	noSuchName := func(q []byte) []byte { m := slices.Clone(q); m[2], m[3] = 0x81, 0x83; return m }
	other := func(q []byte) []byte { m := noSuchName(q); m[0] ^= 1; return m }
	for want, reply := range map[string]func(q []byte, tcp bool) [][]byte{
		"answered via UDP in ": func(q []byte, _ bool) [][]byte {
			if string(q[2:]) != "\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x11opsdesk-dns-check\x00\x00\x01\x00\x01" {
				t.Errorf("%q", q)
			}
			return [][]byte{{}, other(q), q[:2], noSuchName(q)} // what came before was for somebody else
		},
		"answered via TCP in ": func(q []byte, tcp bool) [][]byte {
			if tcp {
				return [][]byte{noSuchName(q)}
			}
			return nil
		},
		"no answer (tcp: short TCP response)": func([]byte, bool) [][]byte { return nil },
		"no answer (tcp: malformed response)": func(q []byte, _ bool) [][]byte { return [][]byte{other(q)} },
	} {
		c := testCall(t)
		testDNS(t, c, reply)
		if a := c.dnsAnswers("127.0.0.1"); !strings.HasPrefix(a.Detail, want) || a.Reachable != strings.HasPrefix(want, "answered") {
			t.Errorf("%s: %+v", want, a)
		}
	}
	c := testCall(t)
	c.DNSPort = 1 // nobody there
	if a := c.dnsAnswers("127.0.0.1"); a.Reachable || !strings.HasPrefix(a.Detail, "no answer (tcp: ") {
		t.Error(a)
	}
}

func TestOwnDNS(t *testing.T) {
	c := testCall(t)
	answering(t, c)
	for text, want := range map[string]string{
		"# note\nnameserver 127.0.0.1\nnameserver 9.9.9.9\n": `{"detail":"nameserver 127.0.0.1, and this server's DNS answers there","nameservers":["127.0.0.1","9.9.9.9"],"via_local":true}`,
		"search home.example\nnameserver 9.9.9.9":            `{"detail":"nameserver(s) 9.9.9.9 are not this server's own DNS","nameservers":["9.9.9.9"],"via_local":false}`,
	} {
		if err := os.WriteFile(c.Resolv, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		c.out.Reset()
		if err := c.cmdOwnDNS(nil); err != nil || strings.TrimSpace(c.out.String()) != want {
			t.Error(err, c.out.String())
		}
	}
}

func TestDeviceDNS(t *testing.T) {
	c := testCall(t)
	put(t, c.profile("nas"), "[Interface]\nAddress = 10.8.0.3/24\n\n[Peer]\nAllowedIPs = 10.8.0.0/24\n")
	has := func(command, want string) {
		t.Helper()
		c.out.Reset()
		if err := dnsCommands[command].run(c, nil); err != nil || !strings.Contains(c.out.String(), want) {
			t.Errorf("%s: %v %s", want, err, c.out.String())
		}
	}
	for dns, changed := range map[string]string{"10.8.0.1": "false", "9.9.9.9": "true"} { // a search domain makes no difference
		if _, err := c.saveServer(map[string]string{"DNS1": dns}); err != nil {
			t.Fatal(err)
		}
		has("dns-status", `"clients":[{"dns":["10.8.0.1","home.example"],"name":"phone","needs_update":`+changed+`}]`)
	}
	has("dns-status", `"split_clients":[{"dns":[],"name":"nas"}]`)
	has("dns-bypass-status", `{"dns":["10.8.0.1","home.example"],"full_tunnel":true,"name":"phone","via_server":true}`)
}
