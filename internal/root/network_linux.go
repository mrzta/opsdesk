package root

import (
	"net/netip"
	"syscall"
)

// knock sends an empty packet out through one card, whatever the routes say.
func knock(card, to string) {
	a, err := netip.ParseAddr(to)
	if err != nil || !a.Is4() {
		return
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer syscall.Close(fd) //nolint:errcheck // nothing was kept
	if syscall.SetsockoptString(fd, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, card) == nil {
		_ = syscall.Sendto(fd, nil, 0, &syscall.SockaddrInet4{Port: 9, Addr: a.As4()})
	}
}
