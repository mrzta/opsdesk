package linux

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"wintray/internal/safe"
	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/share"
)

// The shared network has a process of its own, this same program with ShareArg, as on Windows. It handles packets that others made: a
// fault there does not touch the VPN, and it has given away what root may do.

// ShareArg starts it.
const ShareArg = "--share"

// shareOrder is what it is told on its input. When that closes, it ends.
type shareOrder struct {
	machine.ShareProfile
	Here string `json:"here"` // this PC's address in the VPN
}

func (o shareOrder) link() (l share.Link, err error) {
	if o.Link == nil {
		return l, errors.New("nobody allowed it")
	}
	var errs [4]error
	l.Private, l.Peer, l.Exit = o.Private, o.Link.PublicKey, o.Exit
	l.Here, errs[0] = netip.ParseAddr(o.Here)
	l.Server, errs[1] = netip.ParseAddrPort(o.Link.Endpoint)
	l.Address, errs[2] = netip.ParseAddr(o.Link.Address)
	if o.Net != "" || !o.Exit {
		l.Net, errs[3] = netip.ParsePrefix(o.Net)
	}
	return l, errors.Join(errs[:]...)
}

// nearby lets a connection past the VPN's rules, but only to a device on a network that this PC is on: never over a router.
func nearby(network, address string, c syscall.RawConn) error {
	var err error
	outer := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DONTROUTE, 1) })
	return errors.Join(outer, err, marked(network, address, c))
}

// nobody is who that process becomes: the account that snapd has for this, or without a snap the one of every Linux.
func nobody() int {
	if os.Getenv("SNAP") != "" {
		return 584792 // _daemon_, see system-usernames in snapcraft.yaml
	}
	return 65534
}

// humble gives away all rights of root for good but one, which the mark needs. As root it could still read the files of root, the VPN's key among them, so
// it is somebody else afterwards.
func humble() error {
	if _, _, no := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_KEEPCAPS, 1, 0); no != 0 {
		return no
	}
	id := nobody()
	if err := errors.Join(syscall.Setgroups(nil), syscall.Setresgid(id, id, id), syscall.Setresuid(id, id, id)); err != nil {
		return err
	}
	head := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	keep := [2]unix.CapUserData{{Effective: 1 << unix.CAP_NET_RAW, Permitted: 1 << unix.CAP_NET_RAW}}
	if _, _, no := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); no != 0 {
		return no
	}
	if _, _, no := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&head)), uintptr(unsafe.Pointer(&keep)), 0); no != 0 {
		return no
	}
	return nil
}

// Share is that process. Every second it says when the server was last heard.
func Share() error {
	said := func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) }
	if err := humble(); err != nil {
		said("the rights could not be given away: %v", err)
		return err
	}
	var o shareOrder
	if err := json.NewDecoder(os.Stdin).Decode(&o); err != nil {
		return err
	}
	l, err := o.link()
	if err != nil {
		said("%v", err)
		return err
	}
	var h home
	h.look(false, false)
	go func() {
		for {
			time.Sleep(time.Second)
			h.look(false, false)
		}
	}()
	s, err := share.Start(l, share.World{Home: h.now, Ping: ping, Logf: said, Control: nearby, Out: marked})
	if err != nil {
		said("%v", err)
		return err
	}
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0) // the service is gone, or wants no more of it
	}()
	for {
		at := int64(0)
		if t := s.Handshake(); !t.IsZero() {
			at = t.Unix()
		}
		if _, err := fmt.Println(at); err != nil {
			return err
		}
		time.Sleep(time.Second)
	}
}

// ping asks a device once.
func ping(from, to netip.Addr) bool {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	near := 1 // a device on the shared network is never behind a router; one on the internet, for an exit node, always is
	if from.IsUnspecified() {
		near = 0
	}
	if errors.Join(unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, mark), unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DONTROUTE, near),
		unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2}),
		unix.Bind(fd, &unix.SockaddrInet4{Addr: from.As4()}), unix.Connect(fd, &unix.SockaddrInet4{Addr: to.As4()})) != nil {
		return false
	}
	if _, err := unix.Write(fd, []byte{8, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}); err != nil { // the kernel adds the number and the sum
		return false
	}
	var b [64]byte
	n, err := unix.Read(fd, b[:])
	return err == nil && n >= 8 && b[0] == 0
}

// sharer is the service's side of it.
type sharer struct {
	cmd  *exec.Cmd
	in   io.Closer
	at   atomic.Int64
	gone chan struct{}
}

func startShare(o shareOrder, log func(string, ...any)) (*sharer, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	s := &sharer{cmd: exec.Command(self, ShareArg), gone: make(chan struct{})}
	in, err1 := s.cmd.StdinPipe()
	out, err2 := s.cmd.StdoutPipe()
	wrong, err3 := s.cmd.StderrPipe()
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, err
	}
	if err := s.cmd.Start(); err != nil {
		return nil, err
	}
	s.in = in
	told := make(chan struct{})
	safe.Go(log, "shared network, its words", func() {
		defer close(told)
		lines := 0
		for r := bufio.NewScanner(wrong); r.Scan(); lines++ {
			if lines < 50 { // of one run
				log("shared network: %s", r.Text())
			}
		}
	})
	safe.Go(log, "shared network, its state", func() {
		defer close(s.gone)
		for r := bufio.NewScanner(out); r.Scan(); {
			if at, err := strconv.ParseInt(strings.TrimSpace(r.Text()), 10, 64); err == nil {
				s.at.Store(at)
			}
		}
		<-told
		_ = s.cmd.Wait()
	})
	if err := json.NewEncoder(in).Encode(o); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *sharer) running() bool {
	select {
	case <-s.gone:
		return false
	default:
		return true
	}
}

func (s *sharer) close() {
	_ = s.in.Close()
	_ = s.cmd.Process.Kill()
	select {
	case <-s.gone:
	case <-time.After(3 * time.Second):
	}
}

// ShareUp opens the way from the server to the shared network.
func (e *Engine) ShareUp(s machine.ShareProfile, here string) error {
	o := shareOrder{ShareProfile: s, Here: here}
	if _, err := o.link(); err != nil {
		return err
	}
	up, err := startShare(o, e.Log)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.share = up
	return nil
}

// ShareDown closes it.
func (e *Engine) ShareDown() {
	e.mu.Lock()
	was := e.share
	e.share = nil
	e.mu.Unlock()
	if was != nil {
		was.close()
	}
}

// ShareStats is when the server was last heard on it, and whether it is still at work.
func (e *Engine) ShareStats() (handshake time.Time, running bool) {
	e.mu.Lock()
	s := e.share
	e.mu.Unlock()
	if s == nil || !s.running() {
		return time.Time{}, false
	}
	if at := s.at.Load(); at > 0 {
		handshake = time.Unix(at, 0)
	}
	return handshake, true
}
