//go:build windows

package ui

import (
	"cmp"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/vpn/win"
	"wintray/internal/vpn/wire"
	webwindow "wintray/internal/window"
)

const (
	wordStartup = "--startup"
	windowPlace = "window.txt" // the window keeps its size and place in it
)

var (
	openWndMsg  uint32
	openMsgOnce sync.Once
)

// vpnPageInFront: the page with its status, exit node and leak line is being looked at.
func (state *appState) vpnPageInFront() bool { return state.win.InFront() }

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
	if r := state.setup; r != nil && r.win != nil {
		in.Ask = r.win.page()
	}
	return in
}

// showWindow opens the window, or brings it to the front.
func showWindow(state *appState) {
	if state.win != nil {
		state.win.Show()
		pushWindow(state)
		return
	}
	place := ""
	if dir := dataDir(); dir != "" {
		place = filepath.Join(dir, windowPlace)
	}
	var win *webwindow.Controller
	win, err := webwindow.Open(filepath.Join(filepath.Dir(state.exe), brand.This.Window), place, webwindow.Options{
		Logf: func(format string, a ...any) { state.logf("window: "+format, a...) },
		OnAction: func(a webwindow.Action) {
			post(state, func() {
				dispatchWindowAction(state, a)
				pushWindow(state)
			})
		},
		OnClosed: func(failed error) {
			post(state, func() {
				if state.win != win {
					return
				}
				state.win = nil
				if failed != nil {
					state.windowFailed(failed)
				}
				if r := state.setup; r != nil && r.win != nil && !r.win.view.SecondOff { // the X does what Cancel does
					r.win.press(btnSecond)
				}
			})
		},
	})
	if err != nil {
		state.windowFailed(err)
		return
	}
	state.win, state.winFail = win, ""
	pushWindow(state)
}

func closeWindow(state *appState) {
	if w := state.win; w != nil {
		state.win = nil
		w.Close()
	}
}

// windowFailed says why there is no window. The menu does everything too, and the next click on the icon tries again.
func (state *appState) windowFailed(why error) {
	state.winFail = sentence(why.Error())
	appLog("[error] window: %v", why)
	showBalloon(state, "The window closed", "The VPN is not affected. Click the icon to open it again, or right-click it for the menu.")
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
	if data, err := json.Marshal(view); err == nil {
		state.win.SetView(data)
	}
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
	case "answer":
		if r := state.setup; r != nil && r.win != nil {
			r.win.answered(a)
		}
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
