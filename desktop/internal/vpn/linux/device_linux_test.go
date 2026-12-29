package linux

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// onDevice is how a program picks a network card itself.
func onDevice(name string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		if name == "" {
			return nil
		}
		var err error
		outer := c.Control(func(fd uintptr) { err = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, name) })
		return errors.Join(outer, err)
	}
}
