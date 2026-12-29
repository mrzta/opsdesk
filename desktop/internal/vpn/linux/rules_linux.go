package linux

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"wintray/internal/vpn/firewall"
	"wintray/internal/vpn/machine"
)

const table = "opsdesk_vpn"

// way is where a packet is looked at: made here, for here, or only passing, as those of containers and virtual machines do.
type way int

const (
	leaving way = iota
	coming
	passing
)

// Protect replaces the rules in one step of the kernel, so there is never a moment without. They stay when this process dies.
func (e *Engine) Protect(r machine.Rules) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	plan := firewall.Plan(r, index(Adapter), index(ExitAdapter))
	if len(plan) == 0 {
		if err := unprotect(); err != nil {
			return err
		}
	} else if err := protect(plan); err != nil {
		return fmt.Errorf("Ubuntu's firewall did not take the rules: %w", err)
	}
	e.DNS.Flush() // answers from before came from another DNS server
	return nil
}

func index(name string) uint64 {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return 0
	}
	return uint64(link.Attrs().Index)
}

func ours() *nftables.Table { return &nftables.Table{Name: table, Family: nftables.TableFamilyINet} }

func unprotect() error {
	c := &nftables.Conn{}
	c.AddTable(ours()) // so that there is one to delete
	c.DelTable(ours())
	return c.Flush()
}

func protect(plan []firewall.Rule) error {
	// The highest weight decides, so it comes first.
	plan = slices.Clone(plan)
	slices.SortStableFunc(plan, func(a, b firewall.Rule) int { return int(b.Weight) - int(a.Weight) })
	c := &nftables.Conn{}
	c.AddTable(ours())
	c.DelTable(ours())
	t := c.AddTable(ours())
	before := nftables.ChainPriorityRef(*nftables.ChainPriorityFilter - 10)
	for _, x := range []struct {
		name string
		hook *nftables.ChainHook
		way  way
	}{{"leaving", nftables.ChainHookOutput, leaving}, {"coming", nftables.ChainHookInput, coming}, {"passing", nftables.ChainHookForward, passing}} {
		chain := c.AddChain(&nftables.Chain{Name: x.name, Table: t, Type: nftables.ChainTypeFilter, Hooknum: x.hook, Priority: before})
		for _, line := range lines(plan, x.way) {
			c.AddRule(&nftables.Rule{Table: t, Chain: chain, Exprs: line})
		}
	}
	return c.Flush()
}

var accept = []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}

// lines writes the plan for one way. The first line that fits decides.
func lines(plan []firewall.Rule, w way) (out [][]expr.Any) {
	no := []expr.Any{&expr.Reject{Type: unix.NFT_REJECT_ICMPX_UNREACH, Code: unix.NFT_REJECT_ICMPX_ADMIN_PROHIBITED}} // programs hear it at once
	if w == coming {
		no = []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}}
	}
	own := binaryutil.NativeEndian.PutUint32(mark)
	switch w { // the tunnels' own packets, their answers, and all that stays inside this PC, as the questions to its own DNS resolver
	case leaving:
		out = append(out,
			slices.Concat(meta(expr.MetaKeyMARK, own), []expr.Any{&expr.Immediate{Register: 1, Data: own},
				&expr.Ct{Key: expr.CtKeyMARK, Register: 1, SourceRegister: true}}, accept),
			slices.Concat(meta(expr.MetaKeyOIF, number(1)), accept))
	case coming:
		out = append(out,
			slices.Concat([]expr.Any{&expr.Ct{Key: expr.CtKeyMARK, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: own}}, accept),
			slices.Concat(meta(expr.MetaKeyIIF, number(1)), accept))
	}
	for _, r := range plan {
		if r.Service || r.Loopback || r.Resolver || w == coming && !r.In || w != coming && !r.Out {
			continue
		}
		verdict := no
		if r.Permit {
			verdict = accept
		}
		for _, m := range matches(r, w == coming, w == coming) {
			out = append(out, append(m, verdict...))
		}
		if w == passing && r.Permit && r.Adapter != 0 { // the answers from the VPN to a container
			for _, m := range matches(r, true, true) {
				out = append(out, append(m, verdict...))
			}
		}
	}
	return out
}

func number(n uint32) []byte { return binaryutil.NativeEndian.PutUint32(n) }

func meta(key expr.MetaKey, want []byte) []expr.Any {
	return []expr.Any{&expr.Meta{Key: key, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: want}}
}

func load(base expr.PayloadBase, offset, size uint32) expr.Any {
	return &expr.Payload{DestRegister: 1, Base: base, Offset: offset, Len: size}
}

// matches writes one rule as all combinations of its conditions. in: the other side is where the packet comes from.
func matches(r firewall.Rule, in, from bool) (out [][]expr.Any) {
	var first []expr.Any
	if r.Adapter != 0 {
		key := expr.MetaKeyOIF
		if in {
			key = expr.MetaKeyIIF
		}
		first = meta(key, number(uint32(r.Adapter)))
	}
	out = [][]expr.Any{first}
	each := func(choices [][]expr.Any) {
		if len(choices) == 0 {
			return
		}
		var next [][]expr.Any
		for _, have := range out {
			for _, c := range choices {
				next = append(next, slices.Concat(have, c))
			}
		}
		out = next
	}
	var to [][]expr.Any
	for _, p := range r.To {
		if p.Addr().Is4() && r.V4 || p.Addr().Is6() && r.V6 {
			to = append(to, address(p, from))
		}
	}
	switch {
	case len(r.To) > 0 && len(to) == 0:
		return nil
	case len(to) > 0:
		each(to)
	case r.V4 != r.V6:
		family := byte(unix.NFPROTO_IPV4)
		if r.V6 {
			family = unix.NFPROTO_IPV6
		}
		each([][]expr.Any{meta(expr.MetaKeyNFPROTO, []byte{family})})
	}
	var protocols, near, far [][]expr.Any
	icmp := false
	for _, p := range r.Protocol {
		protocols = append(protocols, meta(expr.MetaKeyL4PROTO, []byte{p}))
		icmp = icmp || p == unix.IPPROTO_ICMPV6
	}
	each(protocols)
	if icmp { // the type and the code are where they are, whoever sends it
		for _, n := range r.Local {
			near = append(near, []expr.Any{load(expr.PayloadBaseTransportHeader, 0, 1), &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{byte(n)}}})
		}
		each(near)
		return out
	}
	port := func(offset uint32, n uint16) []expr.Any {
		return []expr.Any{load(expr.PayloadBaseTransportHeader, offset, 2), &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binary.BigEndian.AppendUint16(nil, n)}}
	}
	mine, other := uint32(0), uint32(2)
	if from {
		mine, other = 2, 0
	}
	for _, n := range r.Local {
		near = append(near, port(mine, n))
	}
	for _, n := range r.Remote {
		far = append(far, port(other, n))
	}
	each(near)
	each(far)
	return out
}

func address(p netip.Prefix, from bool) []expr.Any {
	family, offset := byte(unix.NFPROTO_IPV4), uint32(16)
	if from {
		offset = 12
	}
	if p.Addr().Is6() {
		if family, offset = unix.NFPROTO_IPV6, 24; from {
			offset = 8
		}
	}
	size := p.Addr().BitLen() / 8
	return append(meta(expr.MetaKeyNFPROTO, []byte{family}), load(expr.PayloadBaseNetworkHeader, offset, uint32(size)),
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: uint32(size), Mask: ipNet(p).Mask, Xor: make([]byte, size)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: p.Masked().Addr().AsSlice()})
}
