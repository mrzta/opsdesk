//go:build windows

package winupd

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ole32             = windows.NewLazySystemDLL("ole32.dll")
	oleaut32          = windows.NewLazySystemDLL("oleaut32.dll")
	kernel32Win       = windows.NewLazySystemDLL("kernel32.dll")
	iphlpapiWin       = windows.NewLazySystemDLL("iphlpapi.dll")
	coCreateInstance  = ole32.NewProc("CoCreateInstance")
	sysAllocString    = oleaut32.NewProc("SysAllocString")
	sysFreeString     = oleaut32.NewProc("SysFreeString")
	variantClearProc  = oleaut32.NewProc("VariantClear")
	formatMessage     = kernel32Win.NewProc("FormatMessageW")
	getPowerStatus    = kernel32Win.NewProc("GetSystemPowerStatus")
	setThreadPriority = kernel32Win.NewProc("SetThreadPriority")
	connectivityHint  = iphlpapiWin.NewProc("GetNetworkConnectivityHint")
)

const (
	localeUserDefault = 0x0400

	dispatchMethod      = 0x0001
	dispatchPropertyGet = 0x0002
	dispatchPropertyPut = 0x0004

	dispIDPropertyPut = -3

	dispEException = 0x80020009
)

var (
	clsidUpdateSession    = guid(0x4cb43d7f, 0x7eee, 0x4906, 0x86, 0x98, 0x60, 0xda, 0x1c, 0x38, 0xf2, 0xfe)
	clsidUpdateCollection = guid(0x13639463, 0x00db, 0x4646, 0x80, 0x3d, 0x52, 0x80, 0x26, 0x14, 0x0d, 0x88)
	iidIDispatch          = guid(0x00020400, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46)
)

func guid(a, b, c uint32, rest ...byte) windows.GUID {
	var g windows.GUID
	g.Data1, g.Data2, g.Data3 = a, uint16(b), uint16(c)
	copy(g.Data4[:], rest)
	return g
}

type disp struct {
	ptr unsafe.Pointer
	log logFunc
}

func (d disp) ok() bool { return d.ptr != nil }

func (d disp) logf(format string, a ...any) {
	if d.log != nil {
		d.log(format, a...)
	}
}

// callSlot passes addresses of Go variables as numbers. The directive keeps those variables on the
// heap: on the stack they could move when it grows, and Windows would write to the old place.
//
//go:uintptrescapes
func (d disp) callSlot(slot uintptr, args ...uintptr) uintptr {
	vt := *(*unsafe.Pointer)(d.ptr)
	fn := *(*uintptr)(unsafe.Add(vt, slot*unsafe.Sizeof(uintptr(0))))
	all := make([]uintptr, 1+len(args))
	all[0] = uintptr(d.ptr)
	copy(all[1:], args)
	r, _, _ := syscall.SyscallN(fn, all...)
	return r
}

func (d disp) addRef() {
	if d.ptr != nil {
		d.callSlot(1)
	}
}

func (d disp) release() {
	if d.ptr != nil {
		d.callSlot(2)
	}
}

func failed(r uintptr) bool { return int32(uint32(r)) < 0 }

// NameError says which COM member name was not understood.
type NameError struct {
	Name string
	Code int32
}

func (e *NameError) Error() string {
	return fmt.Sprintf("Windows Update: unknown member %q (0x%08X)", e.Name, uint32(e.Code))
}

type dispparams struct {
	rgvarg            *variant
	rgdispidNamedArgs *int32
	cArgs             uint32
	cNamedArgs        uint32
}

type excepInfo struct {
	wCode             uint16
	wReserved         uint16
	bstrSource        unsafe.Pointer
	bstrDescription   unsafe.Pointer
	bstrHelpFile      unsafe.Pointer
	dwHelpContext     uint32
	pvReserved        uintptr
	pfnDeferredFillIn uintptr
	scode             int32
}

type excepDetails struct {
	scode       int32
	wCode       uint16
	description string
}

func takeBSTR(p unsafe.Pointer) string {
	if p == nil {
		return ""
	}
	defer sysFreeString.Call(uintptr(p))
	n := *(*uint32)(unsafe.Add(p, -4))
	if n == 0 || n > 1<<20 {
		return ""
	}
	u := unsafe.Slice((*uint16)(p), n/2)
	// Copy before SysFreeString runs in the deferred call.
	return strings.Clone(syscall.UTF16ToString(u))
}

// take reads EXCEPINFO and frees all its BSTRs.
func (e *excepInfo) take() excepDetails {
	d := excepDetails{scode: e.scode, wCode: e.wCode}
	if e.bstrSource != nil {
		_ = takeBSTR(e.bstrSource)
		e.bstrSource = nil
	}
	if e.bstrDescription != nil {
		d.description = takeBSTR(e.bstrDescription)
		e.bstrDescription = nil
	}
	if e.bstrHelpFile != nil {
		_ = takeBSTR(e.bstrHelpFile)
		e.bstrHelpFile = nil
	}
	return d
}

func variantClear(v *variant) {
	if variantClearProc.Find() == nil {
		_, _, _ = variantClearProc.Call(uintptr(unsafe.Pointer(v)))
	}
	v.VT = vtEmpty
}

func (v *variant) clear() {
	variantClear(v)
}

func invokeError(hr uintptr, ex excepDetails) error {
	code := int32(uint32(hr))
	if failed(uintptr(uint32(ex.scode))) {
		code = ex.scode
	} else if uint32(code) == dispEException && ex.wCode != 0 {
		code = int32(ex.wCode)
	}
	return &CodeError{Code: code, Detail: CleanText(ex.description)}
}

func (d disp) dispID(name string) (int32, error) {
	ptr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	names := [1]*uint16{ptr}
	var id int32
	nullIID := windows.GUID{}
	hr := d.callSlot(5,
		uintptr(unsafe.Pointer(&nullIID)),
		uintptr(unsafe.Pointer(&names[0])),
		1,
		uintptr(localeUserDefault),
		uintptr(unsafe.Pointer(&id)),
	)
	runtime.KeepAlive(ptr)
	runtime.KeepAlive(names)
	if failed(hr) {
		d.logf("GetIDsOfNames %s hr=0x%08X", name, uint32(hr))
		return 0, &NameError{Name: name, Code: int32(uint32(hr))}
	}
	return id, nil
}

func flagsName(flags uint16) string {
	switch flags {
	case dispatchMethod:
		return "method"
	case dispatchPropertyGet:
		return "get"
	case dispatchPropertyPut:
		return "put"
	}
	return "call"
}

// invoke calls one IDispatch member. It consumes the argument VARIANTs and returns the raw
// result VARIANT; the caller must clear that result with VariantClear.
func (d disp) invoke(name string, flags uint16, args ...variant) (variant, error) {
	id, err := d.dispID(name)
	if err != nil {
		for i := range args {
			args[i].clear()
		}
		return variant{}, err
	}
	vars := make([]variant, len(args))
	for i := range args {
		vars[len(args)-1-i] = args[i]
	}
	var params dispparams
	if len(vars) > 0 {
		params.rgvarg = &vars[0]
		params.cArgs = uint32(len(vars))
	}
	putID := new(int32) // both are reached through params, so they stay where they are
	*putID = dispIDPropertyPut
	if flags == dispatchPropertyPut {
		params.rgdispidNamedArgs = putID
		params.cNamedArgs = 1
	}
	var res variant
	var ex excepInfo
	var argErr uint32
	nullIID := windows.GUID{}
	hr := d.callSlot(6,
		uintptr(id),
		uintptr(unsafe.Pointer(&nullIID)),
		uintptr(localeUserDefault),
		uintptr(flags),
		uintptr(unsafe.Pointer(&params)),
		uintptr(unsafe.Pointer(&res)),
		uintptr(unsafe.Pointer(&ex)),
		uintptr(unsafe.Pointer(&argErr)),
	)
	details := ex.take()
	for i := range vars {
		vars[i].clear()
	}
	runtime.KeepAlive(vars)
	runtime.KeepAlive(&params)
	if failed(hr) {
		d.logf("%s %s hr=0x%08X", flagsName(flags), name, uint32(hr))
		res.clear()
		if details.scode != 0 || details.wCode != 0 {
			d.logf("%s %s exception scode=0x%08X wCode=%d", flagsName(flags), name, uint32(details.scode), details.wCode)
		}
		return variant{}, invokeError(hr, details)
	}
	return res, nil
}

func (d disp) getString(name string, args ...variant) (string, error) {
	res, err := d.invoke(name, dispatchPropertyGet, args...)
	if err != nil {
		return "", err
	}
	defer res.clear()
	return res.stringValue()
}

func (d disp) getLong(name string) (int32, error) {
	res, err := d.invoke(name, dispatchPropertyGet)
	if err != nil {
		return 0, err
	}
	defer res.clear()
	return res.intValue()
}

func (d disp) getBool(name string) (bool, error) {
	res, err := d.invoke(name, dispatchPropertyGet)
	if err != nil {
		return false, err
	}
	defer res.clear()
	return res.boolValue()
}

func (d disp) getDate(name string) (float64, error) {
	res, err := d.invoke(name, dispatchPropertyGet)
	if err != nil {
		return 0, err
	}
	defer res.clear()
	return res.dateValue()
}

func (d disp) getDecimal(name string) (int64, error) {
	res, err := d.invoke(name, dispatchPropertyGet)
	if err != nil {
		return 0, err
	}
	defer res.clear()
	return res.decimalValue()
}

func objectFromVariant(v *variant) (disp, error) {
	switch v.VT {
	case vtEmpty, vtNull:
		return disp{}, errors.New("Windows Update returned no object")
	case vtDispatch:
		p := *(*unsafe.Pointer)(unsafe.Pointer(&v.Val))
		if p == nil {
			return disp{}, errors.New("Windows Update returned no object")
		}
		out := disp{ptr: p}
		out.addRef()
		return out, nil
	default:
		return disp{}, fmt.Errorf("Windows Update returned an unexpected VARIANT type %d", v.VT)
	}
}

func (d disp) getObj(name string, args ...variant) (disp, error) {
	res, err := d.invoke(name, dispatchPropertyGet, args...)
	if err != nil {
		return disp{}, err
	}
	defer res.clear()
	out, err := objectFromVariant(&res)
	if err != nil {
		return disp{}, err
	}
	out.log = d.log
	return out, nil
}

func (d disp) callMethod(name string, args ...variant) (variant, error) {
	return d.invoke(name, dispatchMethod, args...)
}

func (d disp) callObj(name string, args ...variant) (disp, error) {
	res, err := d.invoke(name, dispatchMethod, args...)
	if err != nil {
		return disp{}, err
	}
	defer res.clear()
	out, err := objectFromVariant(&res)
	if err != nil {
		return disp{}, err
	}
	out.log = d.log
	return out, nil
}

func (d disp) callVoid(name string, args ...variant) error {
	res, err := d.invoke(name, dispatchMethod, args...)
	if err != nil {
		return err
	}
	res.clear()
	return nil
}

func (d disp) put(name string, value variant) error {
	res, err := d.invoke(name, dispatchPropertyPut, value)
	if err != nil {
		return err
	}
	res.clear()
	return nil
}

func stringArg(s string) (variant, error) {
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		return variant{}, err
	}
	b, _, _ := sysAllocString.Call(uintptr(unsafe.Pointer(&u[0])))
	runtime.KeepAlive(u)
	if b == 0 {
		return variant{}, errors.New("Windows Update could not make a string.")
	}
	v := variant{VT: vtBSTR}
	*(*uintptr)(unsafe.Pointer(&v.Val)) = b
	return v, nil
}

func objectArg(d disp) variant {
	d.addRef()
	return vDispatchPointer(d.ptr)
}

func coCreate(clsid windows.GUID, logf logFunc) (disp, error) {
	if coCreateInstance.Find() != nil {
		return disp{}, errors.New("COM is not available for Windows Update.")
	}
	var p unsafe.Pointer
	iid := iidIDispatch
	hr, _, _ := syscall.SyscallN(
		coCreateInstance.Addr(),
		uintptr(unsafe.Pointer(&clsid)),
		0,
		1, // CLSCTX_INPROC_SERVER
		uintptr(unsafe.Pointer(&iid)),
		uintptr(unsafe.Pointer(&p)),
	)
	if logf != nil {
		logf("CoCreateInstance hr=0x%08X", uint32(hr))
	}
	if failed(hr) || p == nil {
		return disp{}, &CodeError{Code: int32(uint32(hr))}
	}
	return disp{ptr: p, log: logf}, nil
}

// initCom locks this goroutine to its own thread, lowers its priority and starts COM.
// The returned function undoes all three.
func initCom(logf logFunc) (func(), error) {
	runtime.LockOSThread()
	if setThreadPriority.Find() == nil {
		setThreadPriority.Call(uintptr(windows.CurrentThread()), ^uintptr(0)) // THREAD_PRIORITY_BELOW_NORMAL (-1)
	}
	err := windows.CoInitializeEx(0, 2) // COINIT_APARTMENTTHREADED
	if err != nil {
		if errno, ok := err.(syscall.Errno); !ok || uint32(errno) != 1 { // S_FALSE: already initialised
			runtime.UnlockOSThread()
			return nil, errors.New("COM could not start for Windows Update.")
		}
	}
	if logf != nil {
		logf("CoInitializeEx hr=0x00000000")
	}
	return func() {
		windows.CoUninitialize()
		runtime.UnlockOSThread()
	}, nil
}

func openUpdateSession(logf logFunc) (disp, disp, func(), error) {
	done, err := initCom(logf)
	if err != nil {
		return disp{}, disp{}, func() {}, err
	}
	sess, err := coCreate(clsidUpdateSession, logf)
	if err != nil {
		done()
		return disp{}, disp{}, func() {}, err
	}
	searcher, err := sess.callObj("CreateUpdateSearcher")
	if err != nil {
		sess.release()
		done()
		return disp{}, disp{}, func() {}, err
	}
	return sess, searcher, func() {
		searcher.release()
		sess.release()
		done()
	}, nil
}

func readStringCollection(c disp) ([]string, error) {
	count, err := c.getLong("Count")
	if err != nil {
		return nil, err
	}
	if count < 0 {
		count = 0
	}
	if count > 20 {
		count = 20
	}
	out := make([]string, 0, int(count))
	for i := int32(0); i < count; i++ {
		item, err := c.getString("Item", vInt32(i))
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

func addUpdate(collection, upd disp) error {
	return collection.callVoid("Add", objectArg(upd))
}

func nowTime() int64 { return time.Now().Unix() }
