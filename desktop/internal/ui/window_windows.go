//go:build windows

package ui

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/safe"
	"wintray/internal/vpn/win"
	"wintray/internal/vpn/wire"
	webwindow "wintray/internal/window"
)

const (
	wordStartup = "--startup"

	uiClass         = "UIWindow"
	minWindowWidth  = 820
	minWindowHeight = 600

	wmGetMinMaxInfo = 0x0024
	wmSize          = 0x0005
	wmMove          = 0x0003
	wmSettingChange = 0x001A
	wmDpiChanged    = 0x02E0
	wmExitSizeMove  = 0x0232
	wmActivate      = 0x0006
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
	state     *appState
	hwnd      uintptr
	ctrl      *webwindow.Controller
	maximized bool
	normal    rect32
}

// inFront says whether the person is looking at this window.
func (h *windowHost) inFront() bool {
	if h == nil || h.hwnd == 0 {
		return false
	}
	iconic, _, _ := isIconicProc.Call(h.hwnd)
	return iconic == 0 && call(user32, "GetForegroundWindow") == h.hwnd
}

// vpnPageInFront: the page with its status, exit node and leak line is being looked at.
func (state *appState) vpnPageInFront() bool { return state.win.inFront() && state.win.ctrl != nil }

func (state *appState) logf(format string, a ...any) {
	if state.appLog != nil {
		state.appLog.Logf(format, a...)
		return
	}
	appLog(format, a...)
}

// serverThere says whether the server answers through the VPN, also while it is not known yet where the internet goes.
func serverThere(st *wire.Status) bool {
	return st != nil && st.Phase == "active" && st.Want && (st.Connected || st.Waiting && st.Handshake != 0)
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

// layout fits the page to the window. The page of a minimised window, or one closed to the tray, stays asleep.
func (h *windowHost) layout() {
	if h == nil || h.hwnd == 0 {
		return
	}
	iconic, _, _ := isIconicProc.Call(h.hwnd)
	shown, _, _ := isWindowVisibleProc.Call(h.hwnd)
	h.layoutVisible(iconic == 0 && shown != 0)
}

func (h *windowHost) layoutVisible(visible bool) {
	if h == nil || h.hwnd == 0 || h.ctrl == nil {
		return
	}
	var r rect32
	if ok, _, _ := getClientRectProc.Call(h.hwnd, uintptr(unsafe.Pointer(&r))); ok == 0 || r.Right <= r.Left || r.Bottom <= r.Top {
		return
	}
	h.ctrl.SetBounds(0, 0, r.Right-r.Left, r.Bottom-r.Top)
	h.ctrl.SetVisible(visible)
}

func (h *windowHost) focusActive() {
	if h != nil && h.ctrl != nil {
		h.ctrl.Focus()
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

// signalExistingWindow tells a running copy to open its window.
func signalExistingWindow() {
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

func registerUIWindowClass() error {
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
		Background: call(gdi32, "CreateSolidBrush", uintptr(webwindow.Colours.Page)),
	}
	r, _, _ := registerClass.Call(uintptr(unsafe.Pointer(&c)))
	runtime.KeepAlive(class)
	if r == 0 {
		return errors.New("the window class could not be registered")
	}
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

func newWindowHost(state *appState) (*windowHost, error) {
	if err := registerUIWindowClass(); err != nil {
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
	host := &windowHost{state: state, hwnd: hwnd, normal: rect32{p.X, p.Y, p.X + p.W, p.Y + p.H}, maximized: p.Maximized}
	paintTitle(hwnd)
	hosts[hwnd] = host
	growToMinimum(hwnd, p)

	logf := func(format string, a ...any) { state.logf("window: "+format, a...) }
	ctrl, err := webwindow.New(hwnd, webwindow.Options{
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
				state.windowFailed(reason)
			})
		},
		OnCrashed: func() {
			post(state, func() {
				if state.win != host {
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
				host.focusActive()
			})
		},
	})
	if err != nil {
		delete(hosts, hwnd)
		destroyWindow.Call(hwnd)
		return nil, err
	}
	host.ctrl = ctrl
	return host, nil
}

func showWindow(state *appState) {
	if state.winFail != "" {
		return
	}
	visible := state.win != nil && call(user32, "IsWindowVisible", state.win.hwnd) != 0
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
	savePlacement(h)
	if h.hwnd != 0 {
		delete(hosts, h.hwnd)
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
	appLog("[error] window unavailable: %s", reason)
	showBalloon(state, "No window", reason+" Right-click the icon for the menu.")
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
		h.rememberNormal()
		return 0
	case wmExitSizeMove:
		savePlacement(h)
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
		paintTitle(hwnd)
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
		Status:         withOwnExit(state.status, v.status),
		VPN:            v.status,
		VPNInstalled:   win.Installed(),
		WireGuard:      win.OfficialInstalled(),
		Payload:        win.Installed(),
		HasToken:       hasToken(state),
		ConnectedSince: v.connectedAt,
		ExitSaid:       state.exitSaid,
		Addresses:      v.exits,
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
	newer := ""
	if rel := state.upd.newest(state.status); rel != nil && state.upd.with.Newer(rel.Version) && !state.upd.behind {
		newer = rel.Version
	}
	in.AppUpdate = webwindow.AppUpdate{
		NewerVersion: newer,
		Downloading:  state.upd.busy,
		Downloaded:   state.upd.staged != nil,
		Installing:   state.upd.installing,
		Checking:     state.upd.checking,
		Said:         cmp.Or(state.upd.waiting, state.upd.said),
	}
	in.Device = !in.HasToken && in.Settings.Address != "" && v.status.There()
	in.Seen, in.Login = v.seen, state.login.Login
	in.Login.Busy = in.Login.Busy || state.setup != nil && state.setup.join
	return in
}

func pushWindow(state *appState) {
	if state == nil {
		return
	}
	view := webwindow.BuildView(windowInput(state))
	showTray(state, TrayStateFor(view.VPN))
	if state.win == nil {
		return
	}
	if state.win.ctrl != nil {
		if data, err := json.Marshal(view); err == nil {
			state.win.ctrl.SetView(data)
		}
	}
	state.win.layout()
}

func dispatchWindowAction(state *appState, a webwindow.Action) {
	switch a.Name {
	case "ready":
	case "setup":
		connectPC(state)
	case "other_server":
		if err := letGo(ask); err != nil {
			messageBoxText("The VPN could not be switched off. "+sentence(err.Error()), vpnTitle, MB_OK|MB_ICONWARNING)
			return
		}
		openLogin(state)
	case "sign_in":
		signInAgain(state)
	case "login_server":
		loginServer(state, a.Server)
	case "login":
		loginPerson(state, a.Person, a.Password)
	case "login_back":
		loginBack(state)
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
	case "use_server":
		setExit(state, "")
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
	case "open_app":
		openServer(state)
	case "check_cert":
		checkCertificate(state)
	case "about":
		showAbout(state)
	case "disconnect_all":
		disconnect(state)
	case "uninstall", "remove_wireguard": // Windows removes both from its own list
		openInstalledApps()
	}
}

func chooseExitWindow(state *appState, exit string) {
	if state.status == nil || state.update.Link != core.Live {
		return
	}
	if exit == withOwnExit(state.status, state.vpn.status).Me.Exit {
		return
	}
	if p := state.vpn.status; p != nil && p.Connected && p.Protection != nil && !p.Protection.Partial {
		text := "Change the exit node?\n\nThe internet of this PC is on hold until the new one is there. That takes a few seconds."
		if messageBoxText(text, vpnTitle, MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING) != IDYES {
			return
		}
	}
	setExit(state, exit)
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
