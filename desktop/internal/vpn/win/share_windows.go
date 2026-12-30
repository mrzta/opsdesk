package win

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

	"golang.org/x/sys/windows"

	"wintray/internal/safe"
	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/share"
)

// The shared network has a process of its own, this same program with ShareArg. It handles packets that others made, and the
// firewall rules that keep everything in the VPN end with the service: whatever happens to this one, they stay.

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
	l.Private, l.Peer = o.Private, o.Link.PublicKey
	l.Here, errs[0] = netip.ParseAddr(o.Here)
	l.Server, errs[1] = netip.ParseAddrPort(o.Link.Endpoint)
	l.Address, errs[2] = netip.ParseAddr(o.Link.Address)
	l.Net, errs[3] = netip.ParsePrefix(o.Net)
	return l, errors.Join(errs[:]...)
}

// humble gives away all privileges of Windows' own account for good, and goes down to the low level that browsers give a page: Windows lets that change
// nothing that belongs to others, no service, no program and no setting, whatever the account may do. It can still read. It keeps the account itself,
// because the firewall knows the VPN by it.
func humble() error {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer token.Close()
	buf := make([]byte, 4096) // all that there are fit
	var n uint32
	if err := windows.GetTokenInformation(token, windows.TokenPrivileges, &buf[0], uint32(len(buf)), &n); err != nil {
		return err
	}
	all := (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0]))
	for i := range all.AllPrivileges() {
		all.AllPrivileges()[i].Attributes = windows.SE_PRIVILEGE_REMOVED
	}
	if err := windows.AdjustTokenPrivileges(token, false, all, 0, nil, nil); err != nil {
		return err
	}
	low, err := windows.CreateWellKnownSid(windows.WinLowLabelSid)
	if err != nil {
		return err
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: low, Attributes: windows.SE_GROUP_INTEGRITY}}
	return windows.SetTokenInformation(token, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)), label.Size())
}

// Share is that process. Every second it says when the server was last heard.
func Share() error {
	said := func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) }
	if err := humble(); err != nil {
		said("the rights could not be given away: %v", err)
		return err
	}
	var o shareOrder
	in := json.NewDecoder(os.Stdin)
	if err := in.Decode(&o); err != nil {
		return err
	}
	l, err := o.link()
	if err != nil {
		said("%v", err)
		return err
	}
	var h home
	h.look(true)
	go h.watch(make(chan struct{}))
	s, err := share.Start(l, share.World{Home: h.now, Ping: ping, Logf: said})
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
	s.cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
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
