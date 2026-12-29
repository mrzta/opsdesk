// Package single makes that the app runs once: a second start hands its link to the first, and ends.
package single

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"regexp"
	"time"
)

// Call is what a second start says. Token lets the window come to the front on Wayland.
type Call struct{ Link, Token string }

// Only listens for other starts. It gives nil when the app is open already, and then tells it c.
func Only(path string, c Call) (net.Listener, error) {
	if to, err := net.DialTimeout("unix", path, time.Second); err == nil {
		defer to.Close()
		return nil, json.NewEncoder(to).Encode(c)
	}
	_ = os.Remove(path) // of one that crashed
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	return l, os.Chmod(path, 0o600)
}

var token = regexp.MustCompile(`^[\x21-\x7e]{0,200}$`)

// Answer hands each call on until l closes.
func Answer(l net.Listener, take func(Call)) {
	for {
		from, err := l.Accept()
		if err != nil {
			return
		}
		var c Call
		_ = from.SetDeadline(time.Now().Add(2 * time.Second))
		err = json.NewDecoder(io.LimitReader(from, 4096)).Decode(&c)
		from.Close()
		if err == nil && token.MatchString(c.Token) {
			take(c)
		}
	}
}
