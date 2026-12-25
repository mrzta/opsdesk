//go:build windows

package ui

import (
	"runtime"
	"sync/atomic"
	"syscall"
	"unsafe"
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")

	getModuleHandle   = kernel32.NewProc("GetModuleHandleW")
	createMutex       = kernel32.NewProc("CreateMutexW")
	closeHandle       = kernel32.NewProc("CloseHandle")
	createWindow      = user32.NewProc("CreateWindowExW")
	registerClass     = user32.NewProc("RegisterClassExW")
	defWindowProc     = user32.NewProc("DefWindowProcW")
	postQuit          = user32.NewProc("PostQuitMessage")
	postMessage       = user32.NewProc("PostMessageW")
	getMessage        = user32.NewProc("GetMessageW")
	translateMessage  = user32.NewProc("TranslateMessage")
	dispatchMessage   = user32.NewProc("DispatchMessageW")
	destroyWindow     = user32.NewProc("DestroyWindow")
	setForeground     = user32.NewProc("SetForegroundWindow")
	trackPopup        = user32.NewProc("TrackPopupMenu")
	getCursor         = user32.NewProc("GetCursorPos")
	createPopup       = user32.NewProc("CreatePopupMenu")
	appendMenu        = user32.NewProc("AppendMenuW")
	destroyMenu       = user32.NewProc("DestroyMenu")
	messageBox        = user32.NewProc("MessageBoxW")
	dialogBox         = user32.NewProc("DialogBoxIndirectParamW")
	getDlgItemText    = user32.NewProc("GetDlgItemTextW")
	setDlgItemText    = user32.NewProc("SetDlgItemTextW")
	endDialog         = user32.NewProc("EndDialog")
	getSystemMetrics  = user32.NewProc("GetSystemMetrics")
	createIconRes     = user32.NewProc("CreateIconFromResourceEx")
	registerWindowMsg = user32.NewProc("RegisterWindowMessageW")
	findWindowEx      = user32.NewProc("FindWindowExW")
	windowProcessID   = user32.NewProc("GetWindowThreadProcessId")

	openProcess   = kernel32.NewProc("OpenProcess")
	waitForObject = kernel32.NewProc("WaitForSingleObject")
	moveFileEx    = kernel32.NewProc("MoveFileExW")

	toolhelpSnapshot = kernel32.NewProc("CreateToolhelp32Snapshot")
	process32First   = kernel32.NewProc("Process32FirstW")
	process32Next    = kernel32.NewProc("Process32NextW")
	queryImageName   = kernel32.NewProc("QueryFullProcessImageNameW")
	enumWindows      = user32.NewProc("EnumWindows")

	shellExecute = shell32.NewProc("ShellExecuteW")
	shellNotify  = shell32.NewProc("Shell_NotifyIconW")

	regOpen   = advapi32.NewProc("RegOpenKeyExW")
	regClose  = advapi32.NewProc("RegCloseKey")
	regQuery  = advapi32.NewProc("RegQueryValueExW")
	regSet    = advapi32.NewProc("RegSetValueExW")
	regDelete = advapi32.NewProc("RegDeleteValueW")
)

const (
	CS_HREDRAW          = 0x0002
	CS_VREDRAW          = 0x0001
	WS_OVERLAPPEDWINDOW = 0x00CF0000

	WM_NULL       = 0x0000
	WM_DESTROY    = 0x0002
	WM_CLOSE      = 0x0010
	WM_ENDSESSION = 0x0016
	WM_COMMAND    = 0x0111
	WM_INITDIALOG = 0x0110
	WM_USER       = 0x0400
	WM_APP        = 0x8000
	WM_APP_UPDATE = WM_APP + 1
	WM_APP_AGENT  = WM_APP + 2
	WM_APP_DO     = WM_APP + 3
	WM_RBUTTONUP  = 0x0205
	WM_LBUTTONUP  = 0x0202

	MF_STRING    = 0x0000
	MF_SEPARATOR = 0x0800
	MF_POPUP     = 0x0010
	MF_DISABLED  = 0x0002
	MF_GRAYED    = 0x0001

	TPM_RIGHTBUTTON = 0x0002
	TPM_RETURNCMD   = 0x0100

	NIM_ADD              = 0
	NIM_MODIFY           = 1
	NIM_DELETE           = 2
	NIF_MESSAGE          = 0x0001
	NIF_ICON             = 0x0002
	NIF_TIP              = 0x0004
	NIF_INFO             = 0x10
	NIF_REALTIME         = 0x40
	NIN_BALLOONUSERCLICK = 0x0400 + 5

	MB_OK              = 0
	MB_OKCANCEL        = 1
	MB_YESNO           = 4
	MB_ICONWARNING     = 0x30
	MB_ICONERROR       = 0x10
	MB_ICONINFORMATION = 0x40
	MB_DEFBUTTON2      = 0x100
	MB_SETFOREGROUND   = 0x10000
	IDOK               = 1
	IDCANCEL           = 2
	IDYES              = 6

	SM_CXSMICON = 49
	SM_CYSMICON = 50

	ERROR_ALREADY_EXISTS = 183

	SYNCHRONIZE                       = 0x00100000
	PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
	TH32CS_SNAPPROCESS                = 0x00000002
	WAIT_OBJECT_0                     = 0
	MOVEFILE_DELAY_UNTIL_REBOOT       = 0x4

	HKEY_CURRENT_USER = 0x80000001
	KEY_SET_VALUE     = 0x0002
	KEY_QUERY_VALUE   = 0x0001
	REG_SZ            = 1

	NOTIFY_ICON_UID = 1
)

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   uintptr
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     uintptr
}

type notifyIcon struct {
	Size            uint32
	Wnd             uintptr
	ID              uint32
	Flags           uint32
	CallbackMessage uint32
	Icon            uintptr
	Tip             [128]uint16
	State           uint32
	StateMask       uint32
	Info            [256]uint16
	TimeoutVersion  uint32
	InfoTitle       [64]uint16
	InfoFlags       uint32
	GuidItem        [16]byte
	BalloonFlags    uintptr
}

type point struct {
	X int32
	Y int32
}

type winMsg struct {
	HWND    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Point   point
}

func ptr(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

// modal counts open dialogs and menus: an update waits until none is.
var modal atomic.Int32

func messageBoxText(text, title string, flags uintptr) uintptr {
	modal.Add(1)
	defer modal.Add(-1)
	t, _ := syscall.UTF16PtrFromString(text)
	c, _ := syscall.UTF16PtrFromString(title)
	r, _, _ := messageBox.Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)), flags|MB_SETFOREGROUND)
	runtime.KeepAlive(t)
	runtime.KeepAlive(c)
	return r
}

func appendMenuItem(menu, flags, id uintptr, text string) {
	p, err := syscall.UTF16PtrFromString(text)
	if err != nil {
		return
	}
	appendMenu.Call(menu, flags, id, uintptr(unsafe.Pointer(p)))
	runtime.KeepAlive(p)
}

func setItemText(hwnd uintptr, id int, text string) {
	p, err := syscall.UTF16PtrFromString(text)
	if err != nil {
		return
	}
	setDlgItemText.Call(hwnd, uintptr(id), uintptr(unsafe.Pointer(p)))
	runtime.KeepAlive(p)
}
