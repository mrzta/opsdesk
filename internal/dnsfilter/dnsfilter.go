// Package dnsfilter stands before the server's DNS for devices with a rule for what they may reach. It passes their questions on, and
// says "there is no such name" about a device that they may not reach. Nobody else's questions come here (internal/root/reach.go), and
// without an answer from here such a device has no names at all, never those of the others.
package dnsfilter

import (
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// Port and the slot of the exit: internal/root has the same numbers.
	Port     = 10600
	exitPort = 10530
	slots    = 60

	patience = 5 * time.Second
	idle     = 15 * time.Second
	most     = 256  // questions at a time
	largest  = 4096 // an answer over UDP
)

// Rules are who may know which names.
type Rules struct {
	Ending string
	Names  map[string]netip.Addr                   // without the ending
	May    map[netip.Addr]func(to netip.Addr) bool // each device with a rule, by its address
}

// Filter answers by the newest rules.
type Filter struct {
	rules atomic.Pointer[Rules]
	busy  chan struct{}
	ask   func(slot int) string // the address of the DNS server; a test has its own
}

// New knows no rules yet, so it answers nobody.
func New() *Filter { return &Filter{busy: make(chan struct{}, most)} }

// Set replaces the rules.
func (f *Filter) Set(r *Rules) { f.rules.Store(r) }

// Run answers on the server's own address in the VPN until ctx ends. An address that is not there yet is tried again.
func (f *Filter) Run(ctx context.Context, at func() netip.Addr) {
	said := ""
	for {
		if ip := at(); ip.IsValid() {
			err := f.open(ctx, ip)
			if err == nil {
				return
			}
			if err.Error() != said { // once, not every time
				said = err.Error()
				log.Printf("names: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}

func (f *Filter) open(ctx context.Context, ip netip.Addr) error {
	if f.ask == nil {
		f.ask = func(slot int) string {
			port := 53
			if slot > 0 {
				port = exitPort + slot
			}
			return netip.AddrPortFrom(ip, uint16(port)).String() //nolint:gosec // small numbers
		}
	}
	var all []io.Closer
	end := func() {
		for _, c := range all {
			_ = c.Close()
		}
	}
	for slot := range slots + 1 {
		address := net.JoinHostPort(ip.String(), strconv.Itoa(Port+slot))
		u, err := net.ListenPacket("udp", address)
		if err == nil {
			all = append(all, u)
			var t net.Listener
			if t, err = net.Listen("tcp", address); err == nil {
				all = append(all, t)
				go f.udp(u, slot)
				go f.tcp(t, slot)
				continue
			}
		}
		end()
		return err
	}
	go func() { <-ctx.Done(); end() }()
	return nil
}

func (f *Filter) udp(l net.PacketConn, slot int) {
	buf := make([]byte, largest)
	for {
		n, from, err := l.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		select {
		case f.busy <- struct{}{}:
		default:
			continue // it asks again
		}
		question := append([]byte{}, buf[:n]...)
		go func() {
			defer func() { <-f.busy }()
			if answer := f.answer(sender(from), question, slot, "udp"); answer != nil {
				_, _ = l.WriteTo(answer, from)
			}
		}()
	}
}

func (f *Filter) tcp(l net.Listener, slot int) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case f.busy <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		go func() {
			defer func() { _ = c.Close(); <-f.busy }()
			for {
				_ = c.SetDeadline(time.Now().Add(idle))
				question, err := receive(c)
				if err != nil {
					return
				}
				answer := f.answer(sender(c.RemoteAddr()), question, slot, "tcp")
				if answer == nil || send(c, answer) != nil {
					return
				}
			}
		}()
	}
}

func sender(a net.Addr) netip.Addr {
	p, _ := netip.ParseAddrPort(a.String())
	return p.Addr().Unmap()
}

func receive(c io.Reader) ([]byte, error) {
	var size uint16
	if err := binary.Read(c, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	text := make([]byte, size)
	_, err := io.ReadFull(c, text)
	return text, err
}

func send(c io.Writer, text []byte) error {
	_, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(text))), text...)) //nolint:gosec // it came as one
	return err
}

// answer is what a device gets, or nil: nothing.
func (f *Filter) answer(from netip.Addr, text []byte, slot int, network string) []byte {
	r := f.rules.Load()
	if r == nil || r.May[from] == nil {
		return nil
	}
	h, q, own, ok := read(text)
	if !ok {
		return nil
	}
	if !r.known(from, q.Name.String()) {
		return refusal(h, q)
	}
	// Not the device's own bytes: what was looked at here is what is asked there.
	question := again(h, q, own)
	if question == nil {
		return nil
	}
	c, err := net.DialTimeout(network, f.ask(slot), patience)
	if err != nil {
		return nil
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(patience))
	if network == "tcp" {
		if send(c, question) != nil {
			return nil
		}
		got, err := receive(c)
		if err != nil {
			return nil
		}
		return got
	}
	if _, err := c.Write(question); err != nil {
		return nil
	}
	got := make([]byte, largest)
	n, err := c.Read(got)
	if err != nil {
		return nil
	}
	return got[:n]
}

// read takes a question apart: one ordinary question, and what the device says about its size of answers.
func read(text []byte) (h dnsmessage.Header, q dnsmessage.Question, own *dnsmessage.Resource, ok bool) {
	var p dnsmessage.Parser
	h, err := p.Start(text)
	if err != nil || h.Response || h.OpCode != 0 {
		return h, q, nil, false
	}
	all, err := p.AllQuestions()
	if err != nil || len(all) != 1 || p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return h, q, nil, false
	}
	for _, b := range []byte(all[0].Name.String()) {
		if b <= ' ' || b > '~' {
			return h, q, nil, false
		}
	}
	for {
		a, err := p.AdditionalHeader()
		if err != nil {
			break
		}
		if a.Type == dnsmessage.TypeOPT {
			own = &dnsmessage.Resource{Header: a, Body: &dnsmessage.OPTResource{}}
		}
		if p.SkipAdditional() != nil {
			break
		}
	}
	return h, all[0], own, true
}

func again(h dnsmessage.Header, q dnsmessage.Question, own *dnsmessage.Resource) []byte {
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: h.ID, RecursionDesired: h.RecursionDesired, CheckingDisabled: h.CheckingDisabled, AuthenticData: h.AuthenticData},
		Questions: []dnsmessage.Question{q},
	}
	if own != nil {
		own.Header.Name = dnsmessage.MustNewName(".")
		if size := own.Header.Class; size < 512 || size > largest {
			own.Header.Class = 1232
		}
		m.Additionals = []dnsmessage.Resource{*own}
	}
	out, err := m.Pack()
	if err != nil {
		return nil
	}
	return out
}

func refusal(h dnsmessage.Header, q dnsmessage.Question) []byte {
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true, RCode: dnsmessage.RCodeNameError},
		Questions: []dnsmessage.Question{q},
	}
	out, _ := m.Pack()
	return out
}

// known is whether this device may hear of this name. What is no name or address of ours is anybody's.
func (r *Rules) known(from netip.Addr, name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if back, ok := strings.CutSuffix(name, ".in-addr.arpa"); ok {
		parts := strings.Split(back, ".")
		for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
			parts[i], parts[j] = parts[j], parts[i]
		}
		ip, err := netip.ParseAddr(strings.Join(parts, "."))
		return err != nil || !ip.IsPrivate() || from == ip || r.May[from](ip)
	}
	host := name
	if r.Ending != "" {
		host = strings.TrimSuffix(name, "."+strings.ToLower(r.Ending))
	}
	ip, ours := r.Names[host]
	return !ours || from == ip || r.May[from](ip)
}
