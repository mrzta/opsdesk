package firewall

import (
	"net"
	"time"
)

// rootQuery asks which servers know the root of all names.
var rootQuery = []byte{0x4f, 0x44, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}

// Answers reports whether a DNS server can be asked over UDP. Only an answer counts: when the
// firewall drops the question, Windows still tells the program that it was sent.
func Answers(to string) bool {
	c, err := net.DialTimeout("udp", to, time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	if c.SetDeadline(time.Now().Add(1500*time.Millisecond)) != nil {
		return false
	}
	if _, err := c.Write(rootQuery); err != nil {
		return false
	}
	n, err := c.Read(make([]byte, 1500))
	return err == nil && n > 0
}
