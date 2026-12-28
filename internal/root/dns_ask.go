package root

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Asking a DNS server a question. Go's own resolver does not say how the answer came, nor all that is in it.

var (
	dnsKinds = map[string]uint16{
		"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "CAA": 257,
	}
	dnsCodes = map[int]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
)

type dnsAnswer struct {
	Server    string      `json:"server"`
	TestName  string      `json:"test_name"`
	Reachable bool        `json:"reachable"` // any answer, also "no such name"
	Protocol  string      `json:"protocol"`
	MS        *int        `json:"ms"`
	Rcode     *int        `json:"rcode"`
	Answers   []string    `json:"answers"` // the IPv4 addresses among the records
	Records   []dnsRecord `json:"records,omitzero"`
	Detail    string      `json:"detail"`
}

type dnsRecord struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl"`
}

// askDNS asks a server for a name, over UDP and then TCP.
func (c *Call) askDNS(server, name, kind string, most time.Duration) dnsAnswer {
	query := make([]byte, 2, 300)
	_, _ = rand.Read(query)
	query = append(query, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0) // look it up for me; one question
	for _, label := range strings.FieldsFunc(name, func(r rune) bool { return r == '.' }) {
		query = append(append(query, byte(len(label))), label...)
	}
	query = append(binary.BigEndian.AppendUint16(append(query, 0), dnsKinds[kind]), 0, 1)
	why := "timeout"
	for _, proto := range []string{"udp", "tcp"} {
		a, began := dnsAnswer{Server: server, TestName: name, Protocol: proto}, time.Now()
		cut, err := a.fetch(net.JoinHostPort(server, strconv.Itoa(c.DNSPort)), query, began.Add(most))
		if err != nil {
			why = proto + ": " + plainly(err)
		}
		if err != nil || cut {
			continue
		}
		ms := int(time.Since(began).Milliseconds())
		a.Reachable, a.MS = true, &ms
		a.Detail = fmt.Sprintf("%s via %s in %d ms",
			cmp.Or(dnsCodes[*a.Rcode], fmt.Sprint("rcode ", *a.Rcode)), strings.ToUpper(proto), ms)
		if len(a.Answers) > 0 {
			a.Detail += ": " + strings.Join(a.Answers, ", ")
		}
		return a
	}
	return dnsAnswer{Server: server, TestName: name, Answers: []string{}, Detail: "no answer (" + why + ")"}
}

// dnsAnswers asks our own DNS server for a name it answers by itself, so it says nothing about the internet.
func (c *Call) dnsAnswers(server string) dnsAnswer {
	a := c.askDNS(server, "opsdesk-dns-check", "A", time.Second)
	if _, how, ok := strings.Cut(a.Detail, " via "); ok { // "no such name" is the right answer here, and looks wrong
		a.Detail = "answered via " + how
	}
	return a
}

// plainly is a network error without the addresses that Go puts around it.
func plainly(err error) string {
	var slow net.Error
	var code syscall.Errno
	switch {
	case errors.As(err, &slow) && slow.Timeout():
		return "timed out"
	case errors.As(err, &code):
		return code.Error()
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "short TCP response"
	}
	return err.Error()
}

// fetch sends a question and reads its answer. cut: it was too long for UDP.
func (a *dnsAnswer) fetch(at string, query []byte, until time.Time) (cut bool, err error) {
	conn, err := (&net.Dialer{Deadline: until}).Dial(a.Protocol, at)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(until)
	if a.Protocol == "udp" {
		_, err = conn.Write(query)
		for msg := make([]byte, 4096); err == nil; { // what does not answer this question does not count
			var n int
			if n, err = conn.Read(msg); err == nil && a.read(msg[:n], query[:2]) {
				return msg[2]&2 != 0, nil
			}
		}
		return false, err
	}
	size := binary.BigEndian.AppendUint16(nil, uint16(len(query))) //nolint:gosec // some 270 at most
	if _, err = conn.Write(append(size, query...)); err != nil {
		return false, err
	}
	if _, err = io.ReadFull(conn, size); err != nil {
		return false, err
	}
	msg, err := io.ReadAll(io.LimitReader(conn, int64(binary.BigEndian.Uint16(size))))
	if err == nil && !a.read(msg, query[:2]) {
		err = errors.New("malformed response")
	}
	return false, err
}

// read takes the answer out of a message, which comes from the network: no length in it can be trusted. It is false
// for one that is broken or answers another question; of a list that breaks off, the records before that count.
func (a *dnsAnswer) read(msg, id []byte) bool {
	if len(msg) < 12 || !bytes.Equal(msg[:2], id) {
		return false
	}
	_, at := dnsName(msg, 12)
	if at += 4; at < 16 || at > len(msg) {
		return false
	}
	code := int(msg[3] & 15)
	a.Rcode, a.Answers, a.Records = &code, []string{}, []dnsRecord{}
	for range binary.BigEndian.Uint16(msg[6:]) {
		if _, at = dnsName(msg, at); at < 0 || at+10 > len(msg) {
			break
		}
		kind, ttl := binary.BigEndian.Uint16(msg[at:]), binary.BigEndian.Uint32(msg[at+4:])
		size := int(binary.BigEndian.Uint16(msg[at+8:]))
		if at += 10; at+size > len(msg) {
			break
		}
		r := dnsRecord{strconv.Itoa(int(kind)), dnsValue(msg, at, size, kind), ttl}
		for name, k := range dnsKinds {
			if k == kind {
				r.Type = name
			}
		}
		a.Records = append(a.Records, r)
		if kind == 1 && size == 4 {
			a.Answers = append(a.Answers, r.Value)
		}
		at += size
	}
	return true
}

// dnsName reads a name, which can go on at another place in the message, and says where what follows it begins.
// -1: it is broken.
func dnsName(msg []byte, at int) (name string, next int) {
	var labels []string
	next = -1
	for range 41 { // the places can lead round in a circle
		if at < 0 || at >= len(msg) {
			break
		}
		size, begin := int(msg[at]), at+1
		switch {
		case size >= 0xC0 && begin < len(msg): // the other place
			at = (size&0x3F)<<8 | int(msg[begin])
			if next < 0 {
				next = begin + 1
			}
		case size == 0:
			if next < 0 {
				next = begin
			}
			return cmp.Or(strings.Join(labels, "."), "."), next
		case begin+size > len(msg):
			return "", -1
		default:
			at = begin + size
			labels = append(labels, string(msg[begin:at]))
		}
	}
	return "", -1
}

// dnsValue is a record's value as text. One that is unknown or broken is shown as its bytes.
func dnsValue(msg []byte, at, size int, kind uint16) string {
	raw := msg[at : at+size]
	numbers, named := map[uint16]int{2: 0, 5: 0, 12: 0, 15: 1, 33: 3}[kind] // how many stand before the name
	switch {
	case kind == 1 && size == 4, kind == 28 && size == 16:
		ip, _ := netip.AddrFromSlice(raw)
		return ip.String()
	case named && size > 2*numbers:
		text := ""
		for i := range numbers {
			text += fmt.Sprint(binary.BigEndian.Uint16(raw[2*i:]), " ")
		}
		if name, _ := dnsName(msg, at+2*numbers); name != "" {
			return text + name
		}
	case kind == 6:
		server, next := dnsName(msg, at)
		mail, next := dnsName(msg, next)
		if next >= 0 && next+4 <= at+size {
			return fmt.Sprintf("%s %s serial %d", server, mail, binary.BigEndian.Uint32(msg[next:]))
		}
	case kind == 16:
		text := ""
		for i := 0; i < size; i += 1 + int(raw[i]) {
			text += string(raw[i+1 : min(size, i+1+int(raw[i]))])
		}
		return text
	case kind == 257 && size > 2 && 2+int(raw[1]) <= size:
		value := 2 + int(raw[1])
		return fmt.Sprintf("%d %s %s", raw[0], raw[2:value], raw[value:])
	}
	return hex.EncodeToString(raw)
}
