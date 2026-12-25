//go:build windows

// Package webview holds the one copy of the low-level WebView2/COM calls shared by the two
// views of the app window. The calls go by vtable slot, counted from IUnknown through the
// whole interface chain. The library's generated bindings leave base slots out, so they are
// not used. Handlers are tiny and kept for the life of the program: WebView2 may release
// them late, so it can never reach freed memory.
package webview

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/wailsapp/go-webview2/webviewloader"
	"golang.org/x/sys/windows"
)

// Vtable slots.
const (
	SlotQueryInterface = 0
	SlotAddRef         = 1
	SlotRelease        = 2

	EnvCreateController        = 3 // ICoreWebView2Environment
	EnvCreateResponse          = 4
	EnvCreateControllerOptions = 20 // ICoreWebView2Environment10
	EnvCreateWithOptions       = 21

	OptionsPutInPrivate = 6 // ICoreWebView2ControllerOptions

	CtrlPutVisible  = 4
	CtrlPutBounds   = 6
	CtrlMoveFocus   = 12
	CtrlParentMoved = 23
	CtrlClose       = 24
	CtrlGetWebView  = 25

	ViewGetSettings          = 3
	ViewNavigate             = 5
	ViewAddNavigation        = 7
	ViewAddHistoryChanged    = 13
	ViewAddNavigationDone    = 15
	ViewAddFrameNav          = 17
	ViewAddPermission        = 23
	ViewAddProcessFailed     = 25
	ViewExecuteScript        = 29
	ViewReload               = 31
	ViewPostString           = 33
	ViewAddMessage           = 34
	ViewAddNewWindow         = 44
	ViewAddResource          = 55
	ViewAddResourceFilter    = 57
	ViewRemoveResourceFilter = 58

	View4AddFrameCreated = 73 // ICoreWebView2_4
	View4AddDownload     = 75
	View14AddCertError   = 106 // ICoreWebView2_14
)

// Settings slots.
const (
	PutScript          = 4
	PutWebMessage      = 6
	PutScriptDialogs   = 8
	PutStatusBar       = 10
	PutDevTools        = 12
	PutContextMenus    = 14
	PutHostObjects     = 16
	PutZoomControl     = 18
	PutErrorPage       = 20
	PutAcceleratorKeys = 24 // ICoreWebView2Settings3
	PutPasswordSave    = 26 // ICoreWebView2Settings4
	PutAutofill        = 28
	PutPinchZoom       = 30 // ICoreWebView2Settings5
	PutSwipe           = 32 // ICoreWebView2Settings6
)

// Interface ids.
const (
	IIDEnvironment10 = "{ee0eb9df-6f12-46ce-b53f-3f47b9c928e0}"
	IIDWebView4      = "{20d02d59-6df2-42dc-bd06-f98a694b1302}"
	IIDWebView14     = "{6daa4f10-4a90-4753-8898-77c5df534165}"
	IIDSettings3     = "{fdb5ab74-af33-4854-84f0-0a631deb5eba}"
	IIDSettings4     = "{cb56846c-4168-4d53-b04f-03b6d6796ff2}"
	IIDSettings5     = "{183e7052-1d03-43a0-ab99-98e043b66b39}"
	IIDSettings6     = "{11cb3acd-9bc8-43b8-83bf-f40753714f87}"

	NoInterface = 0x80004002
)

var (
	ole32    = windows.NewLazySystemDLL("ole32.dll")
	shlwapi  = windows.NewLazySystemDLL("shlwapi.dll")
	coInit   = ole32.NewProc("CoInitializeEx")
	shMem    = shlwapi.NewProc("SHCreateMemStream")
	comOnce  sync.Once
	comErr   error
	handlers []any
)

// Available says whether the WebView2 runtime is on this PC, with a plain sentence and the
// technical detail for the log.
func Available() (bool, string, error) {
	version, err := webviewloader.GetAvailableCoreWebView2BrowserVersionString("")
	if err != nil {
		return false, "Microsoft Edge WebView2 could not be found on this PC.", err
	}
	if strings.TrimSpace(version) == "" {
		return false, "Microsoft Edge WebView2 is not installed on this PC.", nil
	}
	return true, "", nil
}

// EnsureCOM starts single-threaded COM once on the UI thread.
func EnsureCOM() error {
	comOnce.Do(func() {
		r, _, _ := coInit.Call(0, 2) // COINIT_APARTMENTTHREADED
		if HRFailed(r) {             // also when the thread is already multi-threaded
			comErr = fmt.Errorf("Windows COM could not be started (error 0x%08X)", uint32(r))
		}
	})
	return comErr
}

// Handler is the COM object behind every callback: IUnknown and one Invoke with two
// arguments, which is the shape of all the WebView2 handlers used here.
type Handler struct {
	vtbl    *[4]uintptr
	invoke  func(a, b uintptr) uintptr
	onPanic func(any)
}

var handlerVtbl = sync.OnceValue(func() *[4]uintptr {
	return &[4]uintptr{
		syscall.NewCallback(func(_ *Handler, _ uintptr, out *uintptr) uintptr {
			if out != nil {
				*out = 0
			}
			return NoInterface // WebView2 only needs Invoke
		}),
		syscall.NewCallback(func(_ *Handler) uintptr { return 1 }),
		syscall.NewCallback(func(_ *Handler) uintptr { return 1 }),
		syscall.NewCallback(func(h *Handler, a, b uintptr) uintptr {
			if h.onPanic != nil {
				defer func() {
					if r := recover(); r != nil {
						h.onPanic(r)
					}
				}()
			}
			return h.invoke(a, b)
		}),
	}
})

// NewHandler wraps invoke so a Go panic never crosses back into Windows. onPanic may be nil.
func NewHandler(onPanic func(any), invoke func(a, b uintptr) uintptr) *Handler {
	h := &Handler{vtbl: handlerVtbl(), invoke: invoke, onPanic: onPanic}
	handlers = append(handlers, h)
	return h
}

// Keep makes sure h is not collected while Windows holds its address.
func Keep(h any) { handlers = append(handlers, h) }

// EnvironmentHandler is the callback object handed to webviewloader.
type EnvironmentHandler struct {
	Completed func(code webviewloader.HRESULT, env *webviewloader.ICoreWebView2Environment) webviewloader.HRESULT
}

func (h *EnvironmentHandler) EnvironmentCompleted(code webviewloader.HRESULT, env *webviewloader.ICoreWebView2Environment) webviewloader.HRESULT {
	if h.Completed == nil {
		return 0
	}
	return h.Completed(code, env)
}

// NewEnvironment starts a private WebView2 environment with its own browser folder.
func NewEnvironment(dir string, completed func(code webviewloader.HRESULT, env *webviewloader.ICoreWebView2Environment) webviewloader.HRESULT) error {
	if err := EnsureCOM(); err != nil {
		return err
	}
	h := &EnvironmentHandler{Completed: completed}
	handlers = append(handlers, h)
	return webviewloader.CreateCoreWebView2EnvironmentWithOptions(h,
		webviewloader.WithUserDataFolder(dir),
		webviewloader.WithExclusiveUserDataFolderAccess(true),
	)
}

// NewController asks the environment for a controller in parent. With private, it uses the
// environment10 options and puts the engine in private mode (no history, no cache).
func NewController(env, parent uintptr, handler *Handler, private bool) uintptr {
	if !private {
		return Vcall(env, EnvCreateController, parent, uintptr(unsafe.Pointer(handler)))
	}
	env10 := QI(env, IIDEnvironment10)
	if env10 == 0 {
		return 0x80004002 // E_NOINTERFACE
	}
	defer Vcall(env10, SlotRelease)
	var options uintptr
	hr := Vcall(env10, EnvCreateControllerOptions, uintptr(unsafe.Pointer(&options)))
	if HRFailed(hr) || options == 0 {
		return hr
	}
	defer Vcall(options, SlotRelease)
	if hr = Vcall(options, OptionsPutInPrivate, 1); HRFailed(hr) {
		return hr
	}
	return Vcall(env10, EnvCreateWithOptions, parent, options, uintptr(unsafe.Pointer(handler)))
}

// Vcall calls slot index of a COM object. The directive keeps Go memory whose address is
// passed here in place until the call returns.
//
//go:uintptrescapes
func Vcall(obj uintptr, index int, args ...uintptr) uintptr {
	if obj == 0 {
		return 0x80004003 // E_POINTER
	}
	vtbl := *(*uintptr)(UnsafeAt(obj))
	fn := *(*uintptr)(UnsafeAt(vtbl + uintptr(index)*unsafe.Sizeof(uintptr(0))))
	r, _, _ := syscall.SyscallN(fn, append([]uintptr{obj}, args...)...)
	return r
}

func HRFailed(hr uintptr) bool { return int32(hr) < 0 }

// UnsafeAt turns a COM pointer held as uintptr back into a pointer. It is not Go memory.
func UnsafeAt(addr uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&addr))
}

func QI(obj uintptr, iid string) uintptr {
	g, err := windows.GUIDFromString(iid)
	if err != nil {
		return 0
	}
	var out uintptr
	if HRFailed(Vcall(obj, SlotQueryInterface, uintptr(unsafe.Pointer(&g)), uintptr(unsafe.Pointer(&out)))) {
		return 0
	}
	return out
}

// ComString reads a string the callee made with CoTaskMemAlloc.
func ComString(obj uintptr, index int) string {
	var p *uint16
	if HRFailed(Vcall(obj, index, uintptr(unsafe.Pointer(&p)))) || p == nil {
		return ""
	}
	defer windows.CoTaskMemFree(unsafe.Pointer(p))
	return windows.UTF16PtrToString(p)
}

// UTF16 is for text made here, which has no NUL; JSON and Clean leave none either.
func UTF16(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		return new(uint16)
	}
	return p
}

// MemStream is a COM stream holding its own copy of data.
func MemStream(data []byte) uintptr {
	var p *byte
	if len(data) > 0 {
		p = &data[0]
	}
	r, _, _ := shMem.Call(uintptr(unsafe.Pointer(p)), uintptr(len(data)))
	runtime.KeepAlive(data)
	return r
}

func GetInt32(obj uintptr, slot int) int32 {
	var v int32
	if HRFailed(Vcall(obj, slot, uintptr(unsafe.Pointer(&v)))) {
		return 0
	}
	return v
}

func GetUint32(obj uintptr, slot int) uint32 {
	var v uint32
	if HRFailed(Vcall(obj, slot, uintptr(unsafe.Pointer(&v)))) {
		return 0
	}
	return v
}

func GetBool(obj uintptr, slot int) bool {
	var v int32
	if HRFailed(Vcall(obj, slot, uintptr(unsafe.Pointer(&v)))) {
		return false
	}
	return v != 0
}

func PutBool(obj uintptr, slot int, value bool) bool {
	v := uintptr(0)
	if value {
		v = 1
	}
	return !HRFailed(Vcall(obj, slot, v))
}
