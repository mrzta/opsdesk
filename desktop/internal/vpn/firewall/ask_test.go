package firewall

import (
	"net"
	"testing"
)

// A sent question is no leak, an answered one is.
func TestAnswers(t *testing.T) {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go func() { // stays silent for the first one, answers the second
		b := make([]byte, 100)
		for i := 0; ; i++ {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			if i > 0 {
				_, _ = c.WriteTo(b[:n], from)
			}
		}
	}()
	if Answers(c.LocalAddr().String()) {
		t.Error("a question without an answer counts as a leak")
	}
	if !Answers(c.LocalAddr().String()) {
		t.Error("an answer does not count as a leak")
	}
}
