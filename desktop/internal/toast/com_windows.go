//go:build windows

package toast

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The WinRT calls go by vtable slot, as in the window package. A WinRT interface has IUnknown
// (0 to 2), IInspectable (3 to 5) and then its own methods from 6. Nothing here hands Windows a
// callback, so there is no handler to keep alive.

var (
	combase       = windows.NewLazySystemDLL("combase.dll")
	roInitialize  = combase.NewProc("RoInitialize")
	roUninit      = combase.NewProc("RoUninitialize")
	roActivate    = combase.NewProc("RoActivateInstance")
	roFactory     = combase.NewProc("RoGetActivationFactory")
	createString  = combase.NewProc("WindowsCreateString")
	deleteString  = combase.NewProc("WindowsDeleteString")
	combaseNeeded = []*windows.LazyProc{roInitialize, roUninit, roActivate, roFactory, createString, deleteString}
)

const (
	roMultiThreaded = 1
	rpcChangedMode  = 0x80010106
	elementNotFound = 0x80070490
)

// hresult is a refusal from Windows.
type hresult struct {
	what string
	code uint32
}

func (e *hresult) Error() string {
	return fmt.Sprintf("notifications: Windows could not %s (error 0x%08X)", e.what, e.code)
}

func check(what string, r uintptr) error {
	if int32(uint32(r)) < 0 {
		return &hresult{what, uint32(r)}
	}
	return nil
}

func notFound(err error) bool {
	var h *hresult
	return errors.As(err, &h) && h.code == elementNotFound
}

// winrt runs f with WinRT started on one thread. A thread that already runs single-threaded COM
// (the window's) is used as it is.
func winrt(f func() error) error {
	for _, p := range combaseNeeded {
		if p.Find() != nil {
			return errors.New("notifications: this Windows has no notification service")
		}
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	r, _, _ := roInitialize.Call(roMultiThreaded)
	if uint32(r) != rpcChangedMode {
		if err := check("start the notification service", r); err != nil {
			return err
		}
		defer roUninit.Call() // also owed after S_FALSE
	}
	return f()
}

type object struct{ p unsafe.Pointer }

// call runs one vtable slot. The directive keeps Go variables whose addresses are passed here
// in place until Windows returns.
//
//go:uintptrescapes
func (o object) call(what string, slot uintptr, args ...uintptr) error {
	if o.p == nil {
		return &hresult{what, 0x80004003} // E_POINTER
	}
	vtbl := *(*unsafe.Pointer)(o.p)
	fn := *(*uintptr)(unsafe.Add(vtbl, slot*unsafe.Sizeof(uintptr(0))))
	r, _, _ := syscall.SyscallN(fn, append([]uintptr{uintptr(o.p)}, args...)...)
	return check(what, r)
}

func (o object) release() {
	if o.p != nil {
		vtbl := *(*unsafe.Pointer)(o.p)
		fn := *(*uintptr)(unsafe.Add(vtbl, 2*unsafe.Sizeof(uintptr(0)))) // IUnknown::Release
		syscall.SyscallN(fn, uintptr(o.p))
	}
}

// query is IUnknown::QueryInterface, slot 0.
func (o object) query(what string, iid windows.GUID) (object, error) {
	var out object
	err := o.call(what, 0, uintptr(unsafe.Pointer(&iid)), uintptr(unsafe.Pointer(&out.p)))
	return got(what, out, err)
}

// got refuses a success that gave nothing.
func got(what string, o object, err error) (object, error) {
	if err == nil && o.p == nil {
		err = &hresult{what, 0x80004003}
	}
	if err != nil {
		return object{}, err
	}
	return o, nil
}

// withStrings makes HSTRINGs for the call and frees them after it.
func withStrings(f func(h []uintptr) error, text ...string) error {
	h := make([]uintptr, 0, len(text))
	defer func() {
		for _, s := range h {
			deleteString.Call(s)
		}
	}()
	for _, s := range text {
		u, err := windows.UTF16FromString(s)
		if err != nil {
			return errors.New("notifications: a text holds a zero character")
		}
		out := new(uintptr)
		r, _, _ := createString.Call(uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(out)))
		runtime.KeepAlive(u)
		if err := check("make a string", r); err != nil {
			return err
		}
		h = append(h, *out)
	}
	return f(h)
}

func factory(class string, iid windows.GUID) (object, error) {
	var out object
	err := withStrings(func(h []uintptr) error {
		r, _, _ := roFactory.Call(h[0], uintptr(unsafe.Pointer(&iid)), uintptr(unsafe.Pointer(&out.p)))
		return check("open "+class, r)
	}, class)
	return got("open "+class, out, err)
}

// activate makes a new object of a class, as its IInspectable.
func activate(class string) (object, error) {
	var out object
	err := withStrings(func(h []uintptr) error {
		r, _, _ := roActivate.Call(h[0], uintptr(unsafe.Pointer(&out.p)))
		return check("create "+class, r)
	}, class)
	return got("create "+class, out, err)
}
