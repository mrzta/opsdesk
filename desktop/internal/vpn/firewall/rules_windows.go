//go:build windows && (amd64 || arm64)

package firewall

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"wintray/brand"
	"wintray/internal/vpn/machine"
)

// Set is a group of rules in place. Windows takes them away when it is closed, and by itself when
// this process ends in any way.
type Set struct{ session uintptr }

// Warning is a non-fatal problem: the other rules are still in place.
type Warning string

func (Warning) IsProtectionProblem() bool { return true }

func (w Warning) Error() string { return string(w) }

// New puts the rules in place, all at once or not at all.
func New(r machine.Rules, tunnel, exit uint64) (out *Set, err error) {
	plan := Plan(r, tunnel, exit)
	if len(plan) == 0 {
		return nil, nil
	}
	// It points into Go's memory; pinned, that stays where it is until Windows has read it.
	b := &builder{}
	defer b.pin.Unpin()
	b.name = display(brand.This.Full)

	s := &session0{display: b.name, flags: sessionDynamic, waitMS: 5000}
	set := &Set{}
	// A fault in building the rules (builder.at on a type it does not know) must not end the
	// service, which would take the rules in place with it. The half-made set goes; the old stays.
	defer func() {
		if v := recover(); v != nil {
			set.Close()
			out, err = nil, fmt.Errorf("the firewall rules could not be built: %.200v", v)
		}
	}()
	if err := call(engineOpen, 0, authnWinNT, 0, b.at(s), uintptr(unsafe.Pointer(&set.session))); err != nil {
		return nil, fmt.Errorf("Windows' firewall service did not answer: %w", err)
	}
	b.session = set.session
	err = call(transactionBegin, b.session, 0)
	if err == nil {
		if err = b.fill(plan); err == nil {
			err = call(transactionDone, b.session)
		}
	}
	if err != nil {
		set.Close() // and with it everything that was begun
		return nil, err
	}
	if b.warning != "" {
		return set, Warning(b.warning)
	}
	return set, nil
}

// Close takes the rules away.
func (s *Set) Close() {
	if s != nil && s.session != 0 {
		_ = call(engineClose, s.session)
		s.session = 0
	}
}

type builder struct {
	pin      runtime.Pinner
	session  uintptr
	name     displayData
	provider windows.GUID
	sublayer windows.GUID
	app      *byteBlob
	service  uintptr // byteBlob with a security descriptor
	resolver uintptr // the same; 0 when Windows does not know its DNS client by name
	warning  string  // non-fatal problem to report while keeping the other rules
}

// at pins what p points to and gives its address.
func (b *builder) at(p any) uintptr {
	b.pin.Pin(p)
	switch p := p.(type) {
	case *session0:
		return uintptr(unsafe.Pointer(p))
	case *provider0:
		return uintptr(unsafe.Pointer(p))
	case *sublayer0:
		return uintptr(unsafe.Pointer(p))
	case *filter0:
		return uintptr(unsafe.Pointer(p))
	case *byteBlob:
		return uintptr(unsafe.Pointer(p))
	case *uint64:
		return uintptr(unsafe.Pointer(p))
	case *v4AddrMask:
		return uintptr(unsafe.Pointer(p))
	case *v6AddrMask:
		return uintptr(unsafe.Pointer(p))
	}
	panic("firewall: not a known type")
}

func (b *builder) names(d displayData) displayData {
	b.pin.Pin(d.name)
	return d
}

func (b *builder) account(sid *windows.SID) (uintptr, error) {
	sd, err := only(sid)
	if err != nil {
		return 0, err
	}
	b.pin.Pin(sd)
	return b.at(&byteBlob{sd.Length(), (*byte)(unsafe.Pointer(sd))}), nil
}

func (b *builder) fill(plan []Rule) error {
	var err error
	if b.provider, err = windows.GenerateGUID(); err != nil {
		return err
	}
	if b.sublayer, err = windows.GenerateGUID(); err != nil {
		return err
	}
	if b.app, err = ownAppID(); err != nil {
		return err
	}
	defer freeMemory.Call(uintptr(unsafe.Pointer(&b.app)))
	sid, err := ownService()
	if err != nil {
		return fmt.Errorf("this service's own account was not found: %w", err)
	}
	if b.service, err = b.account(sid); err != nil {
		return err
	}
	resolverNeeded := false
	for _, r := range plan {
		if r.Resolver {
			resolverNeeded = true
			break
		}
	}
	if sid, _, _, err := windows.LookupSID("", `NT SERVICE\Dnscache`); err == nil {
		if b.resolver, err = b.account(sid); err != nil {
			if resolverNeeded {
				b.warning = fmt.Sprintf("Windows' DNS client could not be looked up: %v", err)
			}
		}
	} else if resolverNeeded {
		b.warning = fmt.Sprintf("Windows' DNS client could not be looked up: %v", err)
	}
	b.pin.Pin(&b.provider)
	name := b.names(b.name)
	if err := call(providerAdd, b.session, b.at(&provider0{key: b.provider, display: name}), 0); err != nil {
		return err
	}
	if err := call(sublayerAdd, b.session, b.at(&sublayer0{key: b.sublayer, display: name, provider: &b.provider, weight: 0xFFFF}), 0); err != nil {
		return err
	}
	for _, r := range plan {
		if r.Resolver && b.resolver == 0 {
			continue
		}
		if err := errors.Join(b.rule(r, r.Out && r.V4, outV4, false), b.rule(r, r.In && r.V4, inV4, false),
			b.rule(r, r.Out && r.V6, outV6, true), b.rule(r, r.In && r.V6, inV6, true)); err != nil {
			return fmt.Errorf("%s: %w", r.Name, err)
		}
	}
	return nil
}

func (b *builder) rule(r Rule, use bool, layer windows.GUID, six bool) error {
	if !use {
		return nil
	}
	var list []condition
	add := func(field windows.GUID, match, kind uint32, data uintptr) {
		list = append(list, condition{field, match, value{kind, data}})
	}
	if r.Service {
		add(conditionAppID, matchEqual, typeByteBlob, uintptr(unsafe.Pointer(b.app)))
		add(conditionUser, matchEqual, typeSecurityDescriptor, b.service)
	}
	if r.Resolver {
		add(conditionUser, matchEqual, typeSecurityDescriptor, b.resolver)
	}
	if r.Adapter != 0 {
		add(conditionInterface, matchEqual, typeUint64, b.at(&r.Adapter))
	}
	if r.Loopback {
		add(conditionFlags, matchFlagsAllSet, typeUint32, isLoopback)
	}
	for _, p := range r.Protocol {
		add(conditionProtocol, matchEqual, typeUint8, uintptr(p))
	}
	for _, p := range r.Local {
		add(conditionLocalPort, matchEqual, typeUint16, uintptr(p))
	}
	for _, p := range r.Remote {
		add(conditionRemotePort, matchEqual, typeUint16, uintptr(p))
	}
	before := len(list)
	for _, p := range r.To {
		if p.Addr().Is6() != six {
			continue
		}
		if six {
			add(conditionRemoteAddress, matchEqual, typeV6AddrMask, b.at(&v6AddrMask{p.Addr().As16(), uint8(p.Bits())}))
		} else {
			add(conditionRemoteAddress, matchEqual, typeV4AddrMask, b.at(&v4AddrMask{number(p.Addr()), ^uint32(0) << (32 - p.Bits())}))
		}
	}
	if len(r.To) > 0 && len(list) == before {
		return nil // nothing of this kind: a rule without addresses would match all of them
	}
	f := &filter0{display: b.names(display(r.Name)), provider: &b.provider, layer: layer, sublayer: b.sublayer,
		weight: value{typeUint8, uintptr(r.Weight)}, count: uint32(len(list)), action: action{kind: actionBlock}}
	if r.Permit {
		f.action.kind = actionPermit
	}
	if r.Service {
		f.flags = clearActionRight // other firewalls' rules do not cut the VPN itself
	}
	if len(list) > 0 {
		b.pin.Pin(&list[0])
		f.conditions = &list[0]
	}
	id := new(uint64)
	return call(filterAdd, b.session, b.at(f), 0, b.at(id))
}

func number(a netip.Addr) uint32 {
	x := a.As4()
	return binary.BigEndian.Uint32(x[:])
}
