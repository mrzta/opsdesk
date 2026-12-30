//go:build windows && (amd64 || arm64)

package firewall

import (
	"crypto/sha256"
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

// Set is the rules while the service runs. Windows takes them away when it is closed, and by itself when
// this process ends in any way. What Keep left holds on.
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
	b := &builder{kept: -1}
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
	// The update's own program calls New too. Without the lasting provider nothing can be kept, but this set holds all the same.
	lasting := base(b.name)
	b.own = lasting != nil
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
	if lasting != nil && b.warning == "" {
		b.warning = fmt.Sprintf("Windows takes no rules that stay without the service: %v", lasting)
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
	own      bool    // provider and sublayer are made for this session alone
	kept     int     // -1: these rules go with the session. Else they stay, and this is the number of the next one
}

// fixed is the same at every start and for every program of this brand, so that one can take away what another kept.
func fixed(what string) windows.GUID {
	h := sha256.Sum256([]byte(what + "\n" + brand.This.Service))
	g := windows.GUID{Data1: binary.BigEndian.Uint32(h[:4]), Data2: binary.BigEndian.Uint16(h[4:6]), Data3: binary.BigEndian.Uint16(h[6:8])}
	copy(g.Data4[:], h[8:16])
	return g
}

// engine opens Windows' firewall engine for things that stay when this process ends.
func engine(name displayData) (session uintptr, b *builder, err error) {
	b = &builder{name: name}
	s := &session0{display: name, waitMS: 5000}
	if err := call(engineOpen, 0, authnWinNT, 0, b.at(s), uintptr(unsafe.Pointer(&session))); err != nil {
		b.pin.Unpin()
		return 0, nil, fmt.Errorf("Windows' firewall service did not answer: %w", err)
	}
	b.session = session
	return session, b, nil
}

// base makes the provider and the sublayer that all rules of this app are in, once. They stay, also over a restart of
// the PC: a rule that stays can only be in such. The provider names the service: when that is no longer registered to
// start with Windows, Windows leaves the kept rules out at its next start. That is the way back for a PC whose program is gone.
func base(name displayData) error {
	session, b, err := engine(name)
	if err != nil {
		return err
	}
	defer b.pin.Unpin()
	defer call(engineClose, session)
	b.provider, b.sublayer = fixed("provider"), fixed("sublayer")
	b.pin.Pin(&b.provider)
	service, _ := windows.UTF16PtrFromString(brand.This.Service)
	b.pin.Pin(service)
	shown := b.names(name)
	if err := call(providerAdd, session, b.at(&provider0{key: b.provider, display: shown, flags: persistent, service: service}), 0); err != nil && err != alreadyExists {
		return err
	}
	if err := call(sublayerAdd, session, b.at(&sublayer0{key: b.sublayer, display: shown, flags: persistent, provider: &b.provider, weight: 0xFFFF}), 0); err != nil && err != alreadyExists {
		return err
	}
	return nil
}

// Keep puts the rules that hold without the service in place of those kept before, in one step: no moment without, and
// after an error the ones before. They stay when this process ends in any way and when the PC starts again. Nothing
// wanted: none stay.
func Keep(r machine.Rules) (err error) {
	name := display(brand.This.Full)
	plan := Floor(r)
	if len(plan) > 0 {
		if err := base(name); err != nil {
			return err
		}
	}
	session, b, err := engine(name)
	if err != nil {
		return err
	}
	defer b.pin.Unpin()
	defer call(engineClose, session) // and with it a step that was not finished
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("the firewall rules could not be built: %.200v", v)
		}
	}()
	if err := call(transactionBegin, session, 0); err != nil {
		return err
	}
	for n := range FloorMost {
		key := fixed(fmt.Sprintf("kept %d", n))
		if err := call(filterDelete, session, b.at(&key)); err != nil && err != filterNotFound {
			return err
		}
	}
	if len(plan) > 0 {
		if err := b.fill(plan); err != nil {
			return err
		}
		if b.kept > FloorMost {
			return errors.New("more rules than can be taken away again")
		}
	}
	return call(transactionDone, session)
}

// Lift takes away all that Keep left, for the installer and for a person whose service does not start any more.
func Lift() error {
	err := Keep(machine.Rules{})
	session, b, open := engine(display(brand.This.Full))
	if open != nil {
		return errors.Join(err, open)
	}
	defer b.pin.Unpin()
	defer call(engineClose, session)
	sublayer, provider := fixed("sublayer"), fixed("provider")
	for _, gone := range []error{call(sublayerDelete, session, b.at(&sublayer)), call(providerDelete, session, b.at(&provider))} {
		if gone != nil && gone != sublayerNotFound && gone != providerNotFound && gone != inUse { // in use: the service runs, with rules of its own
			err = errors.Join(err, gone)
		}
	}
	return err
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
	case *windows.GUID:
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
	b.provider, b.sublayer = fixed("provider"), fixed("sublayer") // base made them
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
	if b.own {
		if b.provider, err = windows.GenerateGUID(); err != nil {
			return err
		}
		if b.sublayer, err = windows.GenerateGUID(); err != nil {
			return err
		}
		name := b.names(b.name)
		if err := call(providerAdd, b.session, b.at(&provider0{key: b.provider, display: name}), 0); err != nil {
			return err
		}
		if err := call(sublayerAdd, b.session, b.at(&sublayer0{key: b.sublayer, display: name, provider: &b.provider, weight: 0xFFFF}), 0); err != nil {
			return err
		}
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
	if b.kept >= 0 {
		f.flags |= persistent
		f.key = fixed(fmt.Sprintf("kept %d", b.kept))
		b.kept++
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
