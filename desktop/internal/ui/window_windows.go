//go:build windows

package ui

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/desk/address"
	deskapp "wintray/internal/desk/app"
	"wintray/internal/desk/bridge"
	"wintray/internal/safe"
	"wintray/internal/vpn/win"
	webwindow "wintray/internal/window"
	"wintray/internal/winupd"
)

const (
	wordStartup = "--startup"

	uiClass         = "UIWindow"
	paneClass       = "VPNPane"
	minWindowWidth  = 820
	minWindowHeight = 600

	wmGetMinMaxInfo = 0x0024
	wmSize          = 0x0005
	wmMove          = 0x0003
	wmSettingChange = 0x001A
	wmDpiChanged    = 0x02E0
	wmExitSizeMove  = 0x0232
	wmTimer         = 0x0113
	wmActivate      = 0x0006
	wmSysCommand    = 0x0112
	sizeMinimized   = 1
	swHide          = 0
	swShow          = 5
	swShowMaximized = 3
	swRestore       = 9
	swpNoZOrder     = 0x0004
	swpNoActivate   = 0x0010
	spiGetWorkArea  = 0x0030
)

var (
	showWindowProc      = user32.NewProc("ShowWindow")
	setWindowPosProc    = user32.NewProc("SetWindowPos")
	getWindowRectProc   = user32.NewProc("GetWindowRect")
	isIconicProc        = user32.NewProc("IsIconic")
	isZoomedProc        = user32.NewProc("IsZoomed")
	isWindowVisibleProc = user32.NewProc("IsWindowVisible")
	getDpiForWindowProc = user32.NewProc("GetDpiForWindow")
	monitorFromRectProc = user32.NewProc("MonitorFromRect")
	getMonitorInfoProc  = user32.NewProc("GetMonitorInfoW")
	sysParamsInfoProc   = user32.NewProc("SystemParametersInfoW")
	getWindowTextProc   = user32.NewProc("GetWindowTextW")
	sendMsgTimeoutProc  = user32.NewProc("SendMessageTimeoutW")
	getClientRectProc   = user32.NewProc("GetClientRect")

	uiClassOnce uintptr
	hosts       = map[uintptr]*windowHost{}
	openWndMsg  uint32
	openMsgOnce sync.Once
)

type rect32 struct{ Left, Top, Right, Bottom int32 }

type minMaxInfo struct {
	Reserved     [2]uint32
	MaxSize      [2]int32
	MaxPosition  [2]int32
	MinTrackSize [2]int32
	MaxTrackSize [2]int32
}

type monitorInfo struct {
	Size    uint32
	Monitor rect32
	Work    rect32
	Flags   uint32
}

type placementFile struct {
	X, Y, W, H int32
	Maximized  bool
}

type windowHost struct {
	state          *appState
	hwnd           uintptr
	ctrl           *webwindow.Controller // the VPN page, on its own local origin
	desk           *deskapp.Desk         // the full app's page, on the server origin
	maximized      bool
	normal         rect32
	reading        bool
	readAt         time.Time
	deskMode       deskapp.Mode
	deskLine       string
	deskUpdateText string
	pane           uintptr // the VPN page's own frame, above the full app's page
	vpnSelected    bool
	revealed       bool
	section        string
	vpnCrashed     bool    // the VPN page's engine stopped; reopening the window starts it again
	wiping         bool    // the full app is being forgotten
	deskZoom       float64 // the full app's page zoom; 0 is not known yet
}

func deskLocalDir() string {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		return ""
	}
	return filepath.Join(local, brand.This.Folder)
}

func deskSettingsPath() string {
	dir := deskLocalDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "settings.json")
}

func deskBrowserDir() string {
	dir := deskLocalDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "browser")
}

// inFront says whether the person is looking at this window.
func (h *windowHost) inFront() bool {
	if h == nil || h.hwnd == 0 {
		return false
	}
	iconic, _, _ := isIconicProc.Call(h.hwnd)
	return iconic == 0 && call(user32, "GetForegroundWindow") == h.hwnd
}

// vpnPageInFront: the VPN page, with its status, exit node and leak line, is being looked at.
func (state *appState) vpnPageInFront() bool {
	h := state.win
	return h.inFront() && h.ctrl != nil && h.viewFor() != deskapp.ViewDesk && h.hostSection() != "pc"
}

// localPageAloneInFront: the local page fills the window, so it is what shows Windows updates.
func (state *appState) localPageAloneInFront() bool {
	h := state.win
	return h.inFront() && h.ctrl != nil && h.viewFor() == deskapp.ViewFull
}

// fullAppInFront: the full app's side menu, with the version row, is being looked at.
func (state *appState) fullAppInFront() bool {
	h := state.win
	return h.inFront() && h.desk != nil && h.deskMode == deskapp.ModeReady
}

// forgetFullApp signs the full app out and clears its server address. The browser's folder can
// only be removed once its engine has let go, so the page starts again after that.
func forgetFullApp(state *appState) {
	state.deskBusy, state.earlyPlace, state.announced = false, "", nil
	dir := deskLocalDir()
	if dir == "" {
		return
	}
	h := state.win
	if h != nil {
		if h.desk != nil {
			h.desk.Destroy()
			h.desk = nil
		}
		h.wiping = true
		h.deskMode, h.deskLine, h.deskUpdateText = deskapp.ModeNotSetUp, "", ""
		h.vpnSelected, h.revealed = false, false
		h.layout()
	}
	failed := func(err error) {
		state.logf("forget: the full app's sign-in or address was not removed: %v", err)
		messageBoxText("The sign-in or address of the app window was not removed.\n\n"+err.Error()+
			"\n\nQuit "+brand.This.Name+", start it again and choose Forget once more.", "Disconnect", MB_OK|MB_ICONWARNING)
	}
	settingsErr := forgetDeskSettings(dir)
	go func() {
		defer safe.Catch(appLog, "forget the full app", afterFault(state, failed))
		err := errors.Join(settingsErr, removeDir(filepath.Join(dir, "browser"), 25, 200*time.Millisecond))
		post(state, func() {
			if err != nil {
				failed(err)
			}
			if h == nil || state.win != h {
				return
			}
			h.wiping = false
			if err := h.startDesk(); err != nil {
				state.logf("window: the full app view could not start: %v", err)
				h.deskMode = deskapp.ModeUnreachable
				h.deskLine = brand.This.Name + " could not open its page."
			} else {
				h.deskMode = deskapp.ModeStarting
			}
			h.layout()
			pushWindow(state)
		})
	}()
}

// vpnConnected says whether the VPN is up now, for ViewFor.
func (h *windowHost) vpnConnected() bool {
	if h == nil || h.state == nil {
		return false
	}
	st := h.state.vpn.status
	return st != nil && st.Phase == "active" && st.Want && st.Connected
}

// onScreen says whether the window is on screen, not closed to the tray or minimised.
func (h *windowHost) onScreen() bool {
	if h == nil || h.hwnd == 0 {
		return false
	}
	iconic, _, _ := isIconicProc.Call(h.hwnd)
	shown, _, _ := isWindowVisibleProc.Call(h.hwnd)
	return iconic == 0 && shown != 0
}

// hostSection is the section of the local page that is beside the full app.
// An empty section means the local page is not covering a full-app section.
func (h *windowHost) hostSection() string {
	if h == nil || h.viewFor() != deskapp.ViewRight {
		return ""
	}
	if h.section == "pc" {
		return "pc"
	}
	return "vpn"
}

// viewFor keeps the two views usable when only one of them could start.
func (h *windowHost) viewFor() deskapp.View {
	if h == nil {
		return deskapp.ViewDesk
	}
	everSignedIn := h.desk != nil && h.desk.Settings().SignedIn
	view := deskapp.ViewFor(h.deskMode, h.vpnConnected(), h.vpnSelected, h.revealed, everSignedIn)
	// A PC with nothing set up yet: the page that connects it, not a VPN page with nothing on it.
	if s := h.state; view == deskapp.ViewFull && s != nil && s.vpn.seen && !hasVPN(s.vpn.status) && s.session == nil {
		view = deskapp.ViewDesk
	}
	if view == deskapp.ViewDesk && h.desk == nil {
		view = deskapp.ViewFull
	}
	if view != deskapp.ViewDesk && h.ctrl == nil {
		view = deskapp.ViewDesk
	}
	return view
}

// layout places both views for the current mode. The pages of a minimised window, or one closed
// to the tray, stay asleep.
func (h *windowHost) layout() {
	if h == nil || h.hwnd == 0 {
		return
	}
	iconic, _, _ := isIconicProc.Call(h.hwnd)
	shown, _, _ := isWindowVisibleProc.Call(h.hwnd)
	h.layoutVisible(iconic == 0 && shown != 0)
}

func (h *windowHost) layoutVisible(visible bool) {
	if h == nil || h.hwnd == 0 {
		return
	}
	var r rect32
	if ok, _, _ := getClientRectProc.Call(h.hwnd, uintptr(unsafe.Pointer(&r))); ok == 0 {
		return
	}
	w, ht := r.Right-r.Left, r.Bottom-r.Top
	if w <= 0 || ht <= 0 {
		return
	}
	if h.desk != nil {
		h.desk.SetBounds(0, 0, w, ht)
		h.desk.SetVisible(visible)
	}
	if h.ctrl == nil {
		return
	}
	dpi := uintptr(96)
	if d, _, _ := getDpiForWindowProc.Call(h.hwnd); d != 0 {
		dpi = d
	}
	switch h.viewFor() {
	case deskapp.ViewRight:
		zoom := h.deskZoom
		if zoom <= 0 {
			zoom = 1
		}
		at := func(css float64, most int32) int32 {
			return max(0, min(most, int32(math.Ceil(css*zoom*float64(dpi)/96))))
		}
		side, top, bottom := paneInsets(float64(w) * 96 / (zoom * float64(dpi)))
		x, y := at(side, w), at(top, ht)
		foot := at(bottom, ht-y)
		h.placePane(x, y, w-x, ht-y-foot)
		h.ctrl.SetVisible(visible)
	case deskapp.ViewFull:
		h.placePane(0, 0, w, ht)
		h.ctrl.SetVisible(visible)
	default:
		h.ctrl.SetVisible(false)
		showWindowProc.Call(h.pane, swHide)
	}
}

// placePane puts the VPN page's own frame on top of the full app's page. Windows stacks the two
// engines by which was ready last, so the order is set again every time.
func (h *windowHost) placePane(x, y, w, ht int32) {
	const top, show = 0, 0x0040 // HWND_TOP, SWP_SHOWWINDOW
	if ok, _, err := setWindowPosProc.Call(h.pane, top, uintptr(x), uintptr(y), uintptr(w), uintptr(ht), swpNoActivate|show); ok == 0 {
		h.state.logf("window: the VPN page could not be placed: %v", err)
	}
	h.ctrl.SetBounds(0, 0, w, ht)
}

func (h *windowHost) focusActive() {
	if h == nil {
		return
	}
	if h.viewFor() == deskapp.ViewDesk {
		if h.desk != nil {
			h.desk.Focus()
		} else if h.ctrl != nil {
			h.ctrl.Focus()
		}
		return
	}
	if h.ctrl != nil {
		h.ctrl.Focus()
	} else if h.desk != nil {
		h.desk.Focus()
	}
}

func checkWindowAvailable(state *appState) {
	if ok, why := webwindow.Available(); !ok {
		state.winFail = why
	}
}

func quietStartup() bool {
	for _, a := range os.Args[1:] {
		if a == wordStartup {
			return true
		}
	}
	return false
}

func registerOpenMessage() uint32 {
	openMsgOnce.Do(func() {
		name, err := syscall.UTF16PtrFromString(brand.This.Tray + "OpenWindow")
		if err != nil {
			return
		}
		r, _, _ := registerWindowMsg.Call(uintptr(unsafe.Pointer(name)))
		runtime.KeepAlive(name)
		openWndMsg = uint32(r)
	})
	return openWndMsg
}

// signalExistingWindow tells a running copy to open its window, or to open a place from a
// notification click.
func signalExistingWindow(place string) {
	class := ptr(brand.This.Tray + "Window")
	defer runtime.KeepAlive(class)
	for i := 0; i < 20; i++ {
		hwnd, _, _ := findWindowEx.Call(0, 0, uintptr(unsafe.Pointer(class)), 0)
		if hwnd != 0 {
			// Windows only lets the running copy come to the front when this one, which the
			// person just opened, allows it.
			var pid uint32
			windowProcessID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
			call(user32, "AllowSetForegroundWindow", uintptr(pid))
			if place != "" {
				if data, ok := bridge.HandoverData(place, toastScheme); ok && len(data) > 0 {
					cs := copyData{Kind: bridge.HandoverType, Size: uint32(len(data)), Data: uintptr(unsafe.Pointer(&data[0]))}
					var answer uintptr
					sent, _, _ := sendMsgTimeoutProc.Call(hwnd, wmCopyData, 0, uintptr(unsafe.Pointer(&cs)),
						smtoAbortIfHung, 5000, uintptr(unsafe.Pointer(&answer)))
					runtime.KeepAlive(data)
					runtime.KeepAlive(&cs)
					if sent == 0 {
						messageBoxText(brand.This.Name+" is already running but did not answer.\n\nRight-click its icon next to the clock, choose Quit, then start it again.",
							brand.This.Name, MB_OK|MB_ICONWARNING)
					}
					return
				}
			}
			if msg := registerOpenMessage(); msg != 0 {
				postMessage.Call(hwnd, uintptr(msg), 0, 0)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func primaryWorkArea() rect32 {
	var r rect32
	if ok, _, _ := sysParamsInfoProc.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&r)), 0); ok == 0 {
		return rect32{0, 0, 1280, 800}
	}
	return r
}

func workAreaFor(r rect32) rect32 {
	m, _, _ := monitorFromRectProc.Call(uintptr(unsafe.Pointer(&r)), 2) // MONITOR_DEFAULTTONEAREST
	if m != 0 {
		var mi monitorInfo
		mi.Size = uint32(unsafe.Sizeof(mi))
		if ok, _, _ := getMonitorInfoProc.Call(m, uintptr(unsafe.Pointer(&mi))); ok != 0 {
			return mi.Work
		}
	}
	return primaryWorkArea()
}

func clampPlace(p placementFile) placementFile {
	if p.W <= 0 || p.H <= 0 {
		p.W, p.H = 900, 640
	}
	r := rect32{p.X, p.Y, p.X + p.W, p.Y + p.H}
	work := workAreaFor(r)
	maxW, maxH := work.Right-work.Left, work.Bottom-work.Top
	if p.W > maxW {
		p.W = maxW
	}
	if p.H > maxH {
		p.H = maxH
	}
	if p.X < work.Left || p.Y < work.Top || p.X+p.W > work.Right || p.Y+p.H > work.Bottom {
		p.X = work.Left + (maxW-p.W)/2
		p.Y = work.Top + (maxH-p.H)/2
		if p.X < work.Left {
			p.X = work.Left
		}
		if p.Y < work.Top {
			p.Y = work.Top
		}
	}
	if p.X < work.Left {
		p.X = work.Left
	}
	if p.Y < work.Top {
		p.Y = work.Top
	}
	if p.X+p.W > work.Right {
		p.X = work.Right - p.W
	}
	if p.Y+p.H > work.Bottom {
		p.Y = work.Bottom - p.H
	}
	return p
}

func placementPath() string {
	if dir := dataDir(); dir != "" {
		return filepath.Join(dir, "window.json")
	}
	return ""
}

func loadPlacement() placementFile {
	p := placementFile{W: 900, H: 640}
	path := placementPath()
	if path == "" {
		return clampPlace(p)
	}
	data, err := os.ReadFile(path)
	if err == nil && len(data) > 4096 {
		setAside(path, errors.New("too large"))
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		appLog("window: the saved size and place were not read: %v", err)
	}
	if err != nil || len(data) > 4096 {
		wa := primaryWorkArea()
		p.X = wa.Left + (wa.Right-wa.Left-p.W)/2
		p.Y = wa.Top + (wa.Bottom-wa.Top-p.H)/2
		return clampPlace(p)
	}
	var got placementFile
	if err := json.Unmarshal(data, &got); err != nil {
		setAside(path, err)
		wa := primaryWorkArea()
		p.X = wa.Left + (wa.Right-wa.Left-p.W)/2
		p.Y = wa.Top + (wa.Bottom-wa.Top-p.H)/2
		return clampPlace(p)
	}
	if got.W > 0 {
		p = got
	}
	clamped := clampPlace(p)
	if clamped.X == 0 && clamped.Y == 0 && p.X == 0 && p.Y == 0 {
		// The first start centres the window.
		wa := primaryWorkArea()
		p.X = wa.Left + (wa.Right-wa.Left-p.W)/2
		p.Y = wa.Top + (wa.Bottom-wa.Top-p.H)/2
		return clampPlace(p)
	}
	return clamped
}

func savePlacement(h *windowHost) {
	if h == nil || h.hwnd == 0 {
		return
	}
	var r rect32
	if ok, _, _ := getWindowRectProc.Call(h.hwnd, uintptr(unsafe.Pointer(&r))); ok == 0 {
		return
	}
	maximized, _, _ := isZoomedProc.Call(h.hwnd)
	iconic, _, _ := isIconicProc.Call(h.hwnd)
	if iconic == 0 {
		if maximized != 0 {
			h.maximized = true
			if h.normal.Right > h.normal.Left && h.normal.Bottom > h.normal.Top {
				r = h.normal
			}
		} else {
			h.maximized = false
			h.normal = r
		}
	}
	if r.Right-r.Left <= 0 || r.Bottom-r.Top <= 0 {
		return
	}
	path := placementPath()
	if path == "" {
		return
	}
	p := placementFile{X: r.Left, Y: r.Top, W: r.Right - r.Left, H: r.Bottom - r.Top, Maximized: h.maximized}
	data, err := json.Marshal(p)
	if err != nil {
		return
	}
	if err := writeFile(path, data); err != nil {
		appLog("window: its size and place were not saved: %v", err)
	}
}

// rememberNormal keeps the size and place to come back to after being maximized.
func (h *windowHost) rememberNormal() {
	if maximized, _, _ := isZoomedProc.Call(h.hwnd); maximized != 0 {
		return
	}
	if iconic, _, _ := isIconicProc.Call(h.hwnd); iconic != 0 {
		return
	}
	var r rect32
	if ok, _, _ := getWindowRectProc.Call(h.hwnd, uintptr(unsafe.Pointer(&r))); ok != 0 {
		h.normal = r
	}
}

func registerUIWindowClass(scheme string) error {
	if uiClassOnce != 0 {
		return nil
	}
	instance, _, _ := getModuleHandle.Call(0)
	class := ptr(brand.This.Tray + uiClass)
	cursor := call(user32, "LoadCursorW", 0, 32512)
	c := wndClassEx{
		Size:      uint32(unsafe.Sizeof(wndClassEx{})),
		Style:     CS_HREDRAW | CS_VREDRAW,
		WndProc:   syscall.NewCallback(windowHostProc),
		Instance:  instance,
		Cursor:    cursor,
		Icon:      loadEmbeddedIcon("app"),
		ClassName: class,
		// Shown until WebView2 draws; lives as long as the class.
		Background: call(gdi32, "CreateSolidBrush", uintptr(webwindow.Colours(scheme).Page)),
	}
	r, _, _ := registerClass.Call(uintptr(unsafe.Pointer(&c)))
	runtime.KeepAlive(class)
	if r == 0 {
		return errors.New("the window class could not be registered")
	}
	pane := ptr(brand.This.Tray + paneClass)
	c.ClassName, c.WndProc, c.Style = pane, defWindowProc.Addr(), 0
	if r, _, _ := registerClass.Call(uintptr(unsafe.Pointer(&c))); r == 0 {
		return errors.New("the VPN page's window class could not be registered")
	}
	runtime.KeepAlive(pane)
	uiClassOnce = r
	return nil
}

// minSize is 820x600 at this DPI, or the whole work area when that is smaller.
func minSize(dpi int, work rect32) (int32, int32) {
	w, h := int32((minWindowWidth*dpi+95)/96), int32((minWindowHeight*dpi+95)/96)
	if wide := work.Right - work.Left; wide > 0 && w > wide {
		w = wide
	}
	if high := work.Bottom - work.Top; high > 0 && h > high {
		h = high
	}
	return w, h
}

// growToMinimum fixes a new window that is too small for its screen's DPI and keeps it on it.
func growToMinimum(hwnd uintptr, p placementFile) {
	dpi, _, _ := getDpiForWindowProc.Call(hwnd)
	if dpi == 0 {
		return
	}
	work := workAreaFor(rect32{p.X, p.Y, p.X + p.W, p.Y + p.H})
	w, h := minSize(int(dpi), work)
	if p.W >= w && p.H >= h {
		return
	}
	w, h = max(w, p.W), max(h, p.H)
	x, y := max(work.Left, min(p.X, work.Right-w)), max(work.Top, min(p.Y, work.Bottom-h))
	setWindowPosProc.Call(hwnd, 0, uintptr(x), uintptr(y), uintptr(w), uintptr(h), swpNoZOrder|swpNoActivate)
}

func (h *windowHost) startDesk() error {
	state := h.state
	logf := func(format string, a ...any) { state.logf("window: "+format, a...) }
	desk, err := deskapp.New(h.hwnd, deskapp.Options{
		Parent:       h.hwnd,
		DataDir:      deskBrowserDir(),
		SettingsPath: deskSettingsPath(),
		Logf:         logf,
		RunLater:     func(f func()) { post(state, f) },
		Scheme:       state.settings.Scheme,
		OnBridge: func(m bridge.Message) {
			post(state, func() {
				if state.win != h {
					return
				}
				handleDeskBridge(state, h, m)
				pushWindow(state)
			})
		},
		OnMode: func(mode deskapp.Mode, line string) {
			post(state, func() {
				if state.win != h {
					return
				}
				h.deskMode, h.deskLine = mode, line
				h.deskUpdateText = ""
				switch mode {
				case deskapp.ModeReady, deskapp.ModeOffline, deskapp.ModeUnreachable: // a failed "Try again" goes back to the VPN page
					h.revealed = false
				case deskapp.ModeSignedOut, deskapp.ModeNotSetUp:
					h.vpnSelected = false
				}
				h.layout()
				pushWindow(state)
				sendDeskUpdate(state)
			})
		},
		OnCode: func(code, origin string) { post(state, func() { openCode(state, code, origin) }) },
		OnOther: func(way string) {
			post(state, func() {
				if way == "file" {
					openSetup(state, fromFile, false)
				} else {
					openSetup(state, newPC, false)
				}
			})
		},
		Covered: func() bool { return h.vpnSelected },
		OnZoom: func(factor float64) {
			post(state, func() {
				if state.win == h {
					h.deskZoom = factor
					h.layout()
				}
			})
		},
		OnPlace: func() {
			post(state, func() {
				if state.win != h {
					return
				}
				h.vpnSelected = false
				h.layout()
				sendDeskUpdate(state)
			})
		},
		Pin: func(origin string) string {
			if saved, err := address.Parse(state.settings.Address); err != nil || saved != origin {
				return ""
			}
			return state.settings.PinSHA256
		},
		OnAddress: func(origin, pin string) {
			post(state, func() {
				if state.settings.Address != "" || origin == "" {
					return
				}
				state.settings.Address, state.settings.PinSHA256 = origin, pin
				if err := core.SaveSettings(state.settings); err != nil {
					appLog("desk: the address was not saved for the tray: %v", err)
				}
			})
		},
	})
	if err != nil {
		return err
	}
	desk.SetScheme(state.settings.Scheme)
	h.desk = desk
	return nil
}

func newWindowHost(state *appState) (*windowHost, error) {
	if err := registerUIWindowClass(state.settings.Scheme); err != nil {
		return nil, err
	}
	p := loadPlacement()
	instance, _, _ := getModuleHandle.Call(0)
	class := ptr(brand.This.Tray + uiClass)
	title := ptr(brand.This.Full)
	hwnd, _, callErr := createWindow.Call(
		0,
		uintptr(unsafe.Pointer(class)),
		uintptr(unsafe.Pointer(title)),
		WS_OVERLAPPEDWINDOW,
		uintptr(p.X), uintptr(p.Y), uintptr(p.W), uintptr(p.H),
		0, 0, instance, 0,
	)
	runtime.KeepAlive(class)
	runtime.KeepAlive(title)
	if hwnd == 0 {
		return nil, fmt.Errorf("the window could not be created: %v", callErr)
	}
	host := &windowHost{state: state, hwnd: hwnd, deskMode: deskapp.ModeStarting,
		normal: rect32{p.X, p.Y, p.X + p.W, p.Y + p.H}, maximized: p.Maximized}
	paintTitle(hwnd, state.settings.Scheme)
	hosts[hwnd] = host
	growToMinimum(hwnd, p)

	logf := func(format string, a ...any) { state.logf("window: "+format, a...) }
	if err := host.startDesk(); err != nil {
		state.logf("window: the full app view could not start: %v", err)
		host.deskMode = deskapp.ModeUnreachable
		host.deskLine = brand.This.Name + " could not open its page."
	}
	pane := ptr(brand.This.Tray + paneClass)
	const childStyle = 0x40000000 | 0x04000000 | 0x02000000 // WS_CHILD, WS_CLIPSIBLINGS, WS_CLIPCHILDREN
	host.pane, _, callErr = createWindow.Call(0, uintptr(unsafe.Pointer(pane)), 0, childStyle, 0, 0, 0, 0, hwnd, 0, instance, 0)
	runtime.KeepAlive(pane)
	if host.pane == 0 {
		state.logf("window: the VPN page's frame could not be created: %v", callErr)
	}
	ctrl, err := webwindow.New(host.pane, webwindow.Options{
		Logf: logf,
		OnAction: func(a webwindow.Action) {
			post(state, func() {
				dispatchWindowAction(state, a)
				pushWindow(state)
			})
		},
		OnFailed: func(reason string) {
			post(state, func() {
				if state.win != host {
					return
				}
				if host.desk != nil {
					state.logf("window: the VPN page stopped: %s", reason)
					if host.ctrl != nil {
						host.ctrl.Destroy()
						host.ctrl = nil
					}
					state.winNoVPN = true
					host.layout()
					pushWindow(state)
					showBalloon(state, "VPN page unavailable", reason+" Use the tray menu for the VPN.", "")
					return
				}
				state.windowFailed(reason)
			})
		},
		OnCrashed: func() {
			post(state, func() {
				if state.win != host {
					return
				}
				if host.desk != nil {
					state.logf("window: the VPN page stopped")
					if host.ctrl != nil {
						host.ctrl.Destroy()
						host.ctrl = nil
					}
					state.winNoVPN, host.vpnCrashed = true, true
					host.layout()
					pushWindow(state)
					showBalloon(state, "VPN page unavailable", "Close this window and open it again. The VPN itself keeps running.", "")
					return
				}
				destroyWindowHost(state) // the next open starts a new engine
			})
		},
		OnReady: func() {
			post(state, func() {
				if state.win != host {
					return
				}
				host.layout()
				pushWindow(state)
				ensureUpdateRead(state, host)
				host.focusActive()
			})
		},
		Scheme: state.settings.Scheme,
	})
	if err != nil {
		if host.desk == nil {
			delete(hosts, hwnd)
			destroyWindow.Call(hwnd)
			return nil, err
		}
		state.logf("window: the VPN page could not start: %v", err)
		state.winNoVPN = true
		showBalloon(state, "VPN page unavailable", err.Error()+" Use the tray menu for the VPN.", "")
		return host, nil
	}
	host.ctrl = ctrl
	state.winNoVPN = false
	if st := state.vpn.status; st != nil && st.Phase == "active" && !st.Want {
		host.vpnSelected = true // the VPN is off: Connect is what is needed first
	}
	return host, nil
}

func showWindow(state *appState) {
	if state.winFail != "" {
		return
	}
	visible := state.win != nil && call(user32, "IsWindowVisible", state.win.hwnd) != 0
	if state.win != nil && state.win.vpnCrashed && !visible && !state.deskBusy {
		destroyWindowHost(state)
	}
	if state.win == nil {
		host, err := newWindowHost(state)
		if err != nil {
			state.windowFailed(err.Error())
			return
		}
		state.win = host
	}
	h := state.win
	if h.hwnd == 0 {
		return
	}
	show := uintptr(swShow)
	if h.maximized && !visible { // one on screen keeps the size it has
		show = swShowMaximized
	}
	if iconic, _, _ := isIconicProc.Call(h.hwnd); iconic != 0 {
		show = swRestore
	}
	showWindowProc.Call(h.hwnd, show)
	setForeground.Call(h.hwnd)
	h.layout()
	h.focusActive()
	ensureUpdateRead(state, h)
	pushWindow(state)
}

func hideWindow(h *windowHost) {
	if h == nil || h.hwnd == 0 {
		return
	}
	savePlacement(h)
	h.layoutVisible(false)
	showWindowProc.Call(h.hwnd, swHide)
}

func destroyWindowHost(state *appState) {
	h := state.win
	if h == nil {
		return
	}
	state.win = nil
	state.winNoVPN = false
	savePlacement(h)
	if h.hwnd != 0 {
		delete(hosts, h.hwnd)
	}
	if h.desk != nil {
		h.desk.Destroy()
		h.desk = nil
	}
	if h.ctrl != nil {
		h.ctrl.Destroy()
		h.ctrl = nil
	}
	if h.hwnd != 0 {
		destroyWindow.Call(h.hwnd)
		h.hwnd = 0
	}
}

// windowFailed brings the full menu back, with the reason on one line.
func (state *appState) windowFailed(reason string) {
	if state.win != nil {
		destroyWindowHost(state)
	}
	if reason == "" {
		reason = "The window could not start."
	}
	state.winFail = reason
	state.winNoVPN = false
	state.manage.agent.Log.Printf("[error] window unavailable: %s", reason)
	showBalloon(state, "No window", reason+" Right-click the icon for the menu.", "")
}

func windowHostProc(hwnd uintptr, msg uint32, wparam, lparam uintptr) uintptr {
	defer safe.Recover(appLog, "app window message")
	h := hosts[hwnd]
	if h == nil {
		r, _, _ := defWindowProc.Call(hwnd, uintptr(msg), wparam, lparam)
		return r
	}
	switch msg {
	case WM_CLOSE:
		hideWindow(h)
		return 0
	case WM_DESTROY:
		delete(hosts, hwnd)
		if h.state.win == h {
			h.state.win = nil
		}
		if h.desk != nil {
			h.desk.Destroy()
			h.desk = nil
		}
		if h.ctrl != nil {
			h.ctrl.Destroy()
			h.ctrl = nil
		}
		h.hwnd = 0
		return 0
	case wmSize:
		if wparam == sizeMinimized {
			h.layoutVisible(false)
		} else {
			h.layoutVisible(true)
			h.rememberNormal()
		}
		return 0
	case wmMove:
		if h.ctrl != nil {
			h.ctrl.Moved()
		}
		if h.desk != nil {
			h.desk.Moved()
		}
		h.rememberNormal()
		return 0
	case wmExitSizeMove:
		savePlacement(h)
		return 0
	case wmTimer:
		if h.desk != nil {
			h.desk.PendingTimer()
		}
		return 0
	case wmGetMinMaxInfo:
		if lparam != 0 {
			mi := (*minMaxInfo)(ptrFromUintptr(lparam))
			dpi := uintptr(96)
			if d, _, _ := getDpiForWindowProc.Call(hwnd); d != 0 {
				dpi = d
			}
			var r rect32
			getWindowRectProc.Call(hwnd, uintptr(unsafe.Pointer(&r)))
			w, ht := minSize(int(dpi), workAreaFor(r))
			mi.MinTrackSize = [2]int32{w, ht}
		}
		return 0
	case wmSettingChange:
		paintTitle(hwnd, h.state.settings.Scheme)
		pushWindow(h.state)
		return 0
	case wmDpiChanged:
		if lparam != 0 {
			r := (*rect32)(ptrFromUintptr(lparam))
			setWindowPosProc.Call(hwnd, 0, uintptr(r.Left), uintptr(r.Top),
				uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), swpNoZOrder|swpNoActivate)
		}
		h.layout()
		return 0
	case wmActivate:
		if (wparam & 0xFFFF) != 0 {
			h.focusActive()
		}
		return 0
	}
	r, _, _ := defWindowProc.Call(hwnd, uintptr(msg), wparam, lparam)
	return r
}

func ptrFromUintptr(p uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&p))
}

func windowInput(state *appState) webwindow.Input {
	now := time.Now().Unix()
	v := &state.vpn
	pcName, _ := os.Hostname()
	in := webwindow.Input{
		PCName:         pcName,
		Settings:       state.settings,
		Update:         state.update,
		Status:         state.status,
		VPN:            v.status,
		VPNInstalled:   win.Installed(),
		WireGuard:      win.OfficialInstalled(),
		Payload:        win.Installed(),
		HasToken:       hasToken(state),
		ConnectedSince: v.connectedAt,
		CheckingLeaks:  v.checking,
		StartupEnabled: startupEnabled(state.settings),
		Now:            now,
	}
	in.Leaks = webwindow.LeakInfo{
		Checked: v.leakChecked, At: v.leakAt, Line: v.leakLine, DNS: v.leakDNS,
		DNSBlocked: v.leakDNSBlocked, IPv6Blocked: v.leakIPv6Blocked, IPv6Unknown: v.leakIPv6Unknown, NameRules: v.leakNameRules,
	}
	in.ExitWhy = core.ExitWhy(state.status, state.update.Link == core.Live)
	in.UpdaterOff = state.upd.with.Off()
	if state.manage.shown.PowerAt > now && state.settings.Manage {
		in.PowerAt = state.manage.shown.PowerAt
	}
	rec, have := state.manage.agent.UpdateSnapshot()
	in.Updates, in.HaveUpdates = rec, have
	if v.status != nil && v.status.Updates != nil {
		in.Progress = v.status.Updates
	} else if have && rec.Install != nil {
		in.Progress = rec.Install
	}
	newer := ""
	if state.status != nil && state.status.Tray != nil && state.status.Tray.Version != "" &&
		state.upd.with.Newer(state.status.Tray.Version) && !state.upd.behind {
		newer = state.status.Tray.Version
	}
	in.CheckingUpdates = state.checkingUpdates
	if state.checkingUpdates && (in.Progress == nil || in.Progress.Finished != 0) {
		in.Progress = &winupd.Progress{State: "searching"} // the page shows it and rests "Check now"
	}
	in.AppUpdate = webwindow.AppUpdate{
		NewerVersion: newer,
		Downloading:  state.upd.busy,
		Downloaded:   state.upd.staged != nil,
		Installing:   state.upd.installing,
		Checking:     state.upd.checking,
		Said:         cmp.Or(state.upd.waiting, state.upd.said),
	}
	for _, r := range state.recent {
		in.Recent = append(in.Recent, webwindow.RecentInput{Title: r.Title, Path: r.Path, At: r.At})
	}
	if state.win != nil && state.win.deskMode != deskapp.ModeReady {
		in.ServerLine = state.win.deskLine
		in.ServerButton = deskapp.ServerButton(state.win.deskMode)
	}
	in.Embedded = state.win != nil && state.win.viewFor() == deskapp.ViewRight
	if in.Embedded && state.win != nil {
		in.Section = state.win.hostSection()
	}
	return in
}

func pushWindow(state *appState) {
	if state == nil || state.win == nil {
		return
	}
	if state.win.ctrl != nil {
		view := webwindow.BuildView(windowInput(state))
		if data, err := json.Marshal(view); err == nil {
			state.win.ctrl.SetView(data)
		}
	}
	sendDeskUpdate(state)
	state.win.layout()
}

// ensureUpdateRead reads Windows Update for the page when the record is old. Opening the window
// is not "Check now", so the battery and metered-network guards stay.
func ensureUpdateRead(state *appState, h *windowHost) {
	if h == nil || h.reading {
		return
	}
	if rec, ok := state.manage.agent.UpdateSnapshot(); ok && rec.OK && rec.Checked > 0 {
		if time.Since(time.Unix(rec.Checked, 0)) < 10*time.Minute {
			return
		}
	}
	h.reading = true
	h.readAt = time.Now()
	send := state.settings.Manage
	go func() {
		defer safe.Catch(appLog, "read updates", afterFault(state, func(error) {
			if state.win == h {
				h.reading = false
			}
			pushWindow(state)
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		_, err := state.manage.agent.ReadUpdates(ctx, false, send)
		post(state, func() {
			if state.win == h {
				h.reading = false
			}
			if err != nil && !winupd.IsSkipped(err) {
				state.manage.agent.Log.Printf("updates: window read failed: %s", err)
			}
			pushWindow(state)
		})
	}()
}

func dispatchWindowAction(state *appState, a webwindow.Action) {
	switch a.Name {
	case "ready":
	case "setup":
		connectPC(state)
	case "new_token":
		openSetup(state, newPC, false)
	case "use_vpn":
		openSetup(state, moveVPN, false)
	case "import_conf":
		openSetup(state, fromFile, false)
	case "connect":
		vpnCommand(state, cmdVPNUp)
	case "disconnect":
		vpnCommand(state, cmdVPNDown)
	case "set_dns":
		setLeaks(state, a.On)
	case "set_kill":
		setKillSwitch(state, a.On)
	case "check_leaks":
		checkLeaks(state)
	case "choose_exit":
		chooseExitWindow(state, a.Exit)
	case "check_updates":
		if state.checkingUpdates {
			return
		}
		state.checkingUpdates = true
		send := state.settings.Manage
		go func() {
			defer safe.Catch(appLog, "check updates", afterFault(state, func(err error) {
				state.checkingUpdates = false
				pushWindow(state)
				messageBoxText(err.Error(), brand.This.Name+" updates", MB_OK|MB_ICONWARNING)
			}))
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			_, err := state.manage.agent.ReadUpdates(ctx, true, send)
			post(state, func() {
				state.checkingUpdates = false
				pushWindow(state)
				switch {
				case winupd.IsSkipped(err):
					messageBoxText(err.Error(), brand.This.Name+" updates", MB_OK)
				case err != nil:
					messageBoxText(winupd.PlainError(err), brand.This.Name+" updates", MB_OK|MB_ICONWARNING)
				}
			})
		}()
	case "install_updates":
		installUpdatesWindow(state, a.IDs)
	case "restart":
		restartWindow(state)
	case "check_app_updates":
		lookForUpdate(state)
	case "install_app_update":
		checkUpdates(state, true)
	case "set_auto_update":
		setAutoUpdate(state, a.On)
	case "set_startup":
		if err := setStartup(state, a.On); err != nil {
			messageBoxText(err.Error(), brand.This.Name, MB_OK|MB_ICONWARNING)
		}
	case "mute_hour":
		mute(state, MuteUntil(time.Now(), false).Unix())
	case "mute_tomorrow":
		mute(state, MuteUntil(time.Now(), true).Unix())
	case "unmute":
		mute(state, 0)
	case "manage":
		if a.On {
			if !state.settings.Manage {
				toggleManage(state)
			}
		} else if state.settings.Manage {
			manageOff(state)
		}
	case "open_page":
		openInApp(state, a.Path)
	case "check_cert":
		checkCertificate(state)
	case "about":
		showAbout(state)
	case "disconnect_all":
		disconnect(state)
	case "cancel_power":
		cancelPower(state)
	case "uninstall", "remove_wireguard": // Windows removes both from its own list
		openInstalledApps()
	case "retry_server":
		if state.update.Link == core.Offline {
			restartClient(state)
		}
		if h := state.win; h != nil {
			if h.desk != nil && h.deskMode == deskapp.ModeOffline {
				h.desk.PostDesktop(`{"reconnect":true}`) // the open page stays, with what is typed in it
			} else if h.desk != nil {
				h.revealed = true
				if h.deskMode != deskapp.ModeSignedOut { // the sign-in page is already there
					h.desk.Retry()
				}
			} else if h.wiping {
				return // it starts again by itself
			} else if err := h.startDesk(); err != nil {
				state.logf("window: the full app view could not start: %v", err)
				h.deskMode = deskapp.ModeUnreachable
				h.deskLine = brand.This.Name + " could not open its page."
			} else {
				h.deskMode = deskapp.ModeStarting
				h.deskLine = ""
				h.revealed = false
			}
			h.layout()
			h.focusActive()
			pushWindow(state)
		}
	}
}

// openInApp shows a page of OpsDesk in this window when the full app is there, else in the browser.
func openInApp(state *appState, path string) {
	place := ""
	if id, ok := strings.CutPrefix(path, "/app/devices/"); ok && id != "" && !strings.ContainsAny(id, "/?#") {
		place = "#/m/" + id
	} else if path == "/app" {
		place = "#/"
	}
	h := state.win
	if place == "" || h == nil || h.desk == nil || h.deskMode != deskapp.ModeReady && h.deskMode != deskapp.ModeOffline {
		openPage(state, path)
		return
	}
	h.vpnSelected = false
	h.layout()
	h.desk.GoPlace(place)
	h.focusActive()
	sendDeskUpdate(state)
}

func handleDeskBridge(state *appState, host *windowHost, m bridge.Message) {
	switch m.Action {
	case "scheme":
		setScheme(state, m.Scheme)
	case "notifications":
		openNotificationSettings()
	case "finished":
		if host.inFront() || Muted(state.settings.MutedUntil, time.Now()) || !state.deskLimiter.Allow(time.Now()) {
			return
		}
		title, body := FinishedNote(m.Title, m.Failed)
		notify(state, "finished", "finished:"+m.ID, title, body, m.Open)
	case "vpn":
		defer sendDeskUpdateForce(state, true) // the menu always hears what is shown now
		if m.Open == "away" {
			host.vpnSelected = false
			host.layout()
			host.focusActive()
			return
		}
		state.logf("window: the VPN page was asked for (mode %d, page there: %t)", host.deskMode, host.ctrl != nil)
		if host.ctrl == nil {
			showBalloon(state, "VPN page unavailable", "Use the tray menu for the VPN.", "")
			return
		}
		host.vpnSelected = true
		host.revealed = false
		if m.Open == "pc" {
			host.section = "pc"
		} else {
			host.section = "vpn"
		}
		host.layout()
		host.focusActive()
	case "note":
		state.deskNote(m)
	case "unote":
		state.deskUnnote(m.ID)
	case "busy":
		state.deskBusy = m.On
	case "update":
		switch m.Do {
		case "state":
			sendDeskUpdateForce(state, true)
		case "check":
			lookForUpdate(state)
		case "install":
			if state.upd.staged != nil {
				installStaged(state, true)
			} else {
				checkUpdates(state, true)
			}
		}
	}
}

func chooseExitWindow(state *appState, exit string) {
	if state.status == nil || state.update.Link != core.Live {
		return
	}
	current := state.status.Me.Exit
	if exit == current {
		return
	}
	if p := state.vpn.status; p != nil && p.Protection != nil && (p.Protection.DNS || p.Protection.Kill) {
		text := "Change the exit node while protection is on?\n\nDNS leak protection or the kill switch stays on. Pages and home devices may be interrupted while the new exit is prepared."
		if messageBoxText(text, vpnTitle, MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING) != IDYES {
			return
		}
	}
	setExit(state, exit)
}

func installUpdatesWindow(state *appState, ids []string) {
	if len(ids) == 0 {
		return
	}
	rec, ok := state.manage.agent.UpdateSnapshot()
	if !ok {
		return
	}
	chosen := map[string]bool{}
	for _, id := range ids {
		chosen[id] = true
	}
	var risky []string
	for _, w := range rec.Waiting {
		if chosen[w.ID] && (w.Kind == "driver" || w.Kind == "feature") {
			title := w.Title
			if title == "" {
				title = w.KB
			}
			if title == "" {
				title = "Windows update"
			}
			risky = append(risky, " - "+title)
		}
	}
	if len(risky) > 0 {
		text := "Install these driver or feature updates?\n\n" + strings.Join(risky, "\n") +
			"\n\nWindows never restarts this PC by itself."
		if messageBoxText(text, brand.This.Name+" updates", MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING) != IDYES {
			return
		}
	}
	go func() {
		defer safe.Catch(appLog, "install updates", afterFault(state, func(err error) {
			messageBoxText(err.Error(), brand.This.Name+" updates", MB_OK|MB_ICONWARNING)
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		err := state.manage.agent.InstallUpdates(ctx, ids)
		post(state, func() {
			if err != nil {
				messageBoxText(err.Error(), brand.This.Name+" updates", MB_OK|MB_ICONWARNING)
			}
			pushWindow(state)
		})
	}()
}

func restartWindow(state *appState) {
	text := "Restart this PC to finish installing Windows updates?\n\nSave your work first. Restarting gives a 1-minute notice."
	if messageBoxText(text, brand.This.Name+" updates", MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING) != IDYES {
		return
	}
	go func() {
		defer safe.Catch(appLog, "restart", afterFault(state, func(err error) {
			messageBoxText(err.Error(), brand.This.Name+" updates", MB_OK|MB_ICONWARNING)
		}))
		err := state.manage.agent.Sys.Power(true, 60)
		post(state, func() {
			if err != nil {
				messageBoxText(err.Error(), brand.This.Name+" updates", MB_OK|MB_ICONWARNING)
				return
			}
			showBalloon(state, "Restart to finish", "Restarting in 1 minute. Save your work.", "")
		})
	}()
}

func setAutoUpdate(state *appState, on bool) {
	noAuto := !on
	if state.settings.NoAutoUpdate == noAuto {
		return
	}
	state.settings.NoAutoUpdate = noAuto
	if noAuto && state.upd.staged != nil {
		if err := os.Remove(state.upd.staged.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			appLog("the staged update could not be removed: %v", err)
		}
		state.upd.staged = nil
	}
	if err := core.SaveSettings(state.settings); err != nil {
		messageBoxText(err.Error(), brand.This.Name, MB_OK|MB_ICONWARNING)
	}
	pushWindow(state)
}

func setScheme(state *appState, scheme string) {
	chosen := webwindow.NormalizeScheme(scheme)
	if state.settings.Scheme == chosen {
		return
	}
	settings := state.settings
	settings.Scheme = chosen
	if err := core.SaveSettings(settings); err != nil {
		messageBoxText(err.Error(), brand.This.Name, MB_OK|MB_ICONWARNING)
		return
	}
	state.settings = settings
	if state.win != nil {
		if state.win.hwnd != 0 {
			paintTitle(state.win.hwnd, chosen)
		}
		if state.win.ctrl != nil {
			state.win.ctrl.SetScheme(chosen)
		}
		if state.win.desk != nil {
			state.win.desk.SetScheme(chosen)
		}
	}
	if state.setup != nil && state.setup.win != nil {
		state.setup.win.setScheme(chosen)
	}
}
