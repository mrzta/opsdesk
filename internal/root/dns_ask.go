package root

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type dnsAnswer struct {
	Reachable bool // any answer, also "no such name"
	Detail    string
}

// dnsAnswers asks our own DNS server for a name it answers by itself, so it says nothing about the internet: over UDP
// and then TCP.
func (c *Call) dnsAnswers(server string) dnsAnswer {
	const name = "opsdesk-dns-check"
	query := make([]byte, 2, 64)
	_, _ = rand.Read(query)
	query = append(query, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, byte(len(name))) // look it up for me; one question
	query = append(append(query, name...), 0, 0, 1, 0, 1)                // its IPv4 address
	why := ""
	for _, proto := range []string{"udp", "tcp"} {
		began := time.Now()
		err := askDNS(proto, net.JoinHostPort(server, strconv.Itoa(c.DNSPort)), query, began.Add(time.Second))
		if err == nil {
			return dnsAnswer{true, fmt.Sprintf("answered via %s in %d ms", strings.ToUpper(proto), time.Since(began).Milliseconds())}
		}
		why = proto + ": " + plainly(err)
	}
	return dnsAnswer{Detail: "no answer (" + why + ")"}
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

// askDNS sends a question and waits for its answer. What does not answer this question does not count.
func askDNS(proto, at string, query []byte, until time.Time) error {
	conn, err := (&net.Dialer{Deadline: until}).Dial(proto, at)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(until)
	answers := func(msg []byte) bool { return len(msg) >= 12 && bytes.Equal(msg[:2], query[:2]) }
	if proto == "udp" {
		_, err = conn.Write(query)
		for msg := make([]byte, 4096); err == nil; {
			var n int
			if n, err = conn.Read(msg); err == nil && answers(msg[:n]) {
				return nil
			}
		}
		return err
	}
	size := binary.BigEndian.AppendUint16(nil, uint16(len(query))) //nolint:gosec // 35
	if _, err = conn.Write(append(size, query...)); err != nil {
		return err
	}
	if _, err = io.ReadFull(conn, size); err != nil {
		return err
	}
	msg := make([]byte, binary.BigEndian.Uint16(size))
	if _, err = io.ReadFull(conn, msg); err == nil && !answers(msg) {
		err = errors.New("malformed response")
	}
	return err
}
