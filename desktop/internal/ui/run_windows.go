//go:build windows

package ui

import (
	"cmp"
	"context"
	"errors"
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
	"wintray/internal/logfile"
	"wintray/internal/safe"
	"wintray/internal/toast"
	"wintray/internal/vpn/win"
	"wintray/internal/vpn/wire"
	webwindow "wintray/internal/window"
)

var instanceName = `Local\` + brand.This.Tray + `SingleInstance`

type session struct {
	gen    uintptr
	cancel context.CancelFunc
	mu     sync.Mutex
	queue  []core.Update
}

func (s *session) add(u core.Update) {
	s.mu.Lock()
	s.queue = append(s.queue, u)
	s.mu.Unlock()
}

func (s *session) take() []core.Update {
	s.mu.Lock()
	q := s.queue
	s.queue = nil
	s.mu.Unlock()
	return q
}

type appState struct {
	settings  core.Settings
	vault     core.Vault
	status    *core.Status
	update    core.Update
	icons     map[string]uintptr
	hwnd      uintptr
	tray      notifyIcon
	trayShows TrayState
	session   *session
	gen       uintptr

	upd updates

	vpn       vpnState
	exitBusy  bool
	exitTimes exitTimes // when it tries its exit node again
	exitSaid  string    // why the exit node is not there yet
	exitStop  context.CancelFunc
	exitThen  func() // what the person chose meanwhile
	doMu      sync.Mutex
	do        []func() // run on the UI thread

	setup     *setupRun // the open setup window
	installed bool      // started from the installer's last page

	exe                string
	toastApp           toast.App
	toastReady         bool
	notificationReason string

	win       *webwindow.Controller
	shareBusy bool // the shared network is being changed
	shareNext time.Time
	peersBusy bool // it is being said that the other devices are reached without the server, and which ones
	peersNext time.Time
	shareSaid string // why it could not be
	boxes     []*box // messages and questions over the page, the newest last
	winFail   string // why the window could not be opened the last time
	login     login
	findNext  time.Time // when findServer may look again

	appLog *logfile.Logger
}

var (
	stateStore        = map[uintptr]*appState{}
	taskbarCreatedMsg uint32
	singleMutex       uintptr
)

const (
	toastAppID  = "OpsDesk.VPN.Tray"
	toastScheme = "opsdesk-vpn"
)

func notificationApp(exe string) toast.App {
	iconPath := ""
	if dir := dataDir(); dir != "" {
		iconPath = filepath.Join(dir, "app.ico")
	}
	return toast.App{
		ID:       toastAppID,
		Name:     brand.This.Name,
		IconPath: iconPath,
		Scheme:   toastScheme,
		Exe:      exe,
	}
}

func Run() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if handleCommandArgs() {
		return
	}

	exe, exeErr := os.Executable()
	if exeErr != nil {
		messageBoxText("Could not find where this program is running from.", brand.This.Name, MB_OK|MB_ICONERROR)
		return
	}
	var appLogger *logfile.Logger
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		dir := filepath.Join(local, brand.This.Folder)
		_ = os.Remove(filepath.Join(dir, "logship.json")) // of versions before 4.4, which sent their log to the server
		if l, logErr := logfile.Open(filepath.Join(dir, "app.log")); logErr == nil {
			appLogger = l
			defer appLogger.Close()
		}
	}
	logf := func(format string, a ...any) {
		if appLogger != nil {
			appLogger.Logf(format, a...)
		} else {
			appLog(format, a...)
		}
	}
	settings, err := core.LoadSettings()
	if err != nil {
		appLog("settings: %s: %v", err, errors.Unwrap(err))
		tellBox(err.Error(), brand.This.Name+" settings")
		settings = core.Settings{}
	}
	// The installer starts the app at sign-in for everybody; this person may have said no.
	if quietStartup() && settings.NoStartup {
		return
	}
	removeOldCopy(exe, &settings) // before the one-instance check: the old copy may be running

	mutexName, _ := syscall.UTF16PtrFromString(instanceName)
	mutex, _, callErr := createMutex.Call(0, 1, uintptr(unsafe.Pointer(mutexName)))
	// After an update the old window closes by itself; the new one waits for that.
	for range 60 {
		if callErr != syscall.Errno(ERROR_ALREADY_EXISTS) || !startedWith(wordUpdated) {
			break
		}
		closeHandle.Call(mutex)
		time.Sleep(500 * time.Millisecond)
		mutex, _, callErr = createMutex.Call(0, 1, uintptr(unsafe.Pointer(mutexName)))
	}
	runtime.KeepAlive(mutexName)
	if mutex == 0 {
		messageBoxText(brand.This.Name+" could not start.", brand.This.Name, MB_OK|MB_ICONERROR)
		return
	}
	if callErr == syscall.Errno(ERROR_ALREADY_EXISTS) {
		if !quietStartup() && !startedWith(wordUpdated) {
			signalExistingWindow()
		}
		return
	}
	singleMutex = mutex
	logf("[info] app: started version %s", core.Version)

	state := &appState{
		settings: settings,
		vault:    core.NewVault(),
		update:   core.Update{Link: core.Connecting},
		icons:    make(map[string]uintptr),
		exe:      exe,
		appLog:   appLogger,
	}
	removeOldPages()
	state.toastApp = notificationApp(exe)
	if iconErr := toast.WriteIcon(state.toastApp.IconPath); iconErr != nil {
		appLog("notifications: the icon could not be saved: %v", iconErr)
		state.toastApp.IconPath = ""
	}
	if registerErr := toast.Register(state.toastApp); registerErr != nil {
		appLog("notifications: could not set up the notification: %v", registerErr)
	} else if allowed, why := toast.Allowed(state.toastApp); !allowed {
		state.notificationReason = why
		appLog("[warn] notifications: %s", why)
	} else {
		state.toastReady = true
	}
	state.installed = startedWith(wordInstalled)

	token := ""
	if state.settings.Address != "" {
		tok, loadErr := state.vault.Load(state.settings.Address)
		if loadErr != nil {
			tellBox(loadErr.Error(), brand.This.Name)
		}
		token = tok
	}

	taskbarName, _ := syscall.UTF16PtrFromString("TaskbarCreated")
	taskbarMsg, _, _ := registerWindowMsg.Call(uintptr(unsafe.Pointer(taskbarName)))
	runtime.KeepAlive(taskbarName)
	taskbarCreatedMsg = uint32(taskbarMsg)
	registerOpenMessage()

	instance, _, _ := getModuleHandle.Call(0)
	className, _ := syscall.UTF16PtrFromString(brand.This.Tray + "Window")
	windowTitle, _ := syscall.UTF16PtrFromString(brand.This.Tray)
	callback := syscall.NewCallback(wndProc)
	class := wndClassEx{
		Size:      uint32(unsafe.Sizeof(wndClassEx{})),
		Style:     CS_HREDRAW | CS_VREDRAW,
		WndProc:   callback,
		Instance:  instance,
		ClassName: className,
	}
	registerClass.Call(uintptr(unsafe.Pointer(&class)))
	hwnd, _, callErr2 := createWindow.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(windowTitle)),
		WS_OVERLAPPEDWINDOW,
		0, 0, 0, 0,
		0, 0, instance, uintptr(unsafe.Pointer(state)),
	)
	runtime.KeepAlive(className)
	runtime.KeepAlive(windowTitle)
	runtime.KeepAlive(callback)
	if hwnd == 0 {
		messageBoxText(brand.This.Name+" could not create its tray window: "+callErr2.Error(), brand.This.Name, MB_OK|MB_ICONERROR)
		return
	}
	state.hwnd = hwnd
	stateStore[hwnd] = state

	state.icons["healthy"] = loadEmbeddedIcon("healthy")
	state.icons["warning"] = loadEmbeddedIcon("warning")
	state.icons["critical"] = loadEmbeddedIcon("critical")
	state.icons["unknown"] = loadEmbeddedIcon("not-connected")

	state.tray = notifyIcon{
		Size:            uint32(unsafe.Sizeof(notifyIcon{})),
		Wnd:             hwnd,
		ID:              NOTIFY_ICON_UID,
		Flags:           NIF_MESSAGE | NIF_ICON | NIF_TIP,
		CallbackMessage: WM_USER,
		Icon:            state.icons["unknown"],
	}
	CopyUTF16(state.tray.Tip[:], brand.This.Name+" VPN")
	shellNotify.Call(NIM_ADD, uintptr(unsafe.Pointer(&state.tray)))

	if token != "" {
		startClient(state, token)
	}
	inWindow = state
	runUpdates(state)
	runVPN(state)
	back := state.settings.OpenAfterUpdate
	comeBack(state, false)
	if !quietStartup() && (!startedWith(wordUpdated) || back) { // an update in the background stays quiet
		showWindow(state)
	}
	pump()
	if r := state.setup; r != nil && r.cancel != nil {
		r.cancel() // the service goes back to the old connection, also when this is not in time
		time.Sleep(1500 * time.Millisecond)
	}
	closeWindow(state)
	shellNotify.Call(NIM_DELETE, uintptr(unsafe.Pointer(&state.tray)))
	stopClient(state)
}

// pump runs the message loop until the program quits.
func pump() {
	for {
		var msg winMsg
		if r, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0); int32(r) <= 0 {
			return
		}
		translateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		dispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func confirmCert(address, sha string) bool {
	if strings.TrimSpace(sha) == "" {
		tellBox("The server's certificate could not be read. Try again.", brand.This.Name+" certificate")
		return false
	}
	return askBox(CertPrompt(address, sha), "Is this your server?", "Yes, use it", "Cancel", true)
}

func stopClient(state *appState) {
	state.gen++
	if state.session != nil {
		state.session.cancel()
		state.session = nil
	}
}

func startClient(state *appState, token string) {
	stopClient(state)
	gen := state.gen
	ctx, cancel := context.WithCancel(context.Background())
	sess := &session{gen: gen, cancel: cancel}
	state.session = sess
	if state.hwnd != 0 {
		state.update = core.Update{Link: core.Connecting, Status: state.status}
		pushWindow(state)
	}
	client, err := serverClient(state.settings, token)
	if err != nil {
		state.update = core.Update{Link: core.Offline, Status: state.status, Why: err.Error()}
		if state.hwnd != 0 {
			pushWindow(state)
		}
		return
	}
	updates := make(chan core.Update, 16)
	go safe.Loop(appLog, "server stream", ctx.Done(), func() { client.Run(ctx, updates) })
	hwnd := state.hwnd
	go func() {
		defer safe.Recover(appLog, "server updates")
		for {
			select {
			case <-ctx.Done():
				return
			case u, ok := <-updates:
				if !ok {
					return
				}
				if ctx.Err() != nil {
					return
				}
				sess.add(u)
				postMessage.Call(hwnd, WM_APP_UPDATE, uintptr(gen), 0)
			}
		}
	}()
}

func wndProc(hwnd uintptr, msg uint32, wparam, lparam uintptr) uintptr {
	// A Go panic cannot cross back into Windows: it would end the app with the tray icon.
	defer safe.Recover(appLog, "window message")
	state := getState(hwnd)
	if state == nil {
		if msg == WM_DESTROY {
			postQuit.Call(0)
		}
		r, _, _ := defWindowProc.Call(hwnd, uintptr(msg), wparam, lparam)
		return r
	}
	if taskbarCreatedMsg != 0 && msg == taskbarCreatedMsg {
		shellNotify.Call(NIM_ADD, uintptr(unsafe.Pointer(&state.tray)))
		return 0
	}
	if openWndMsg != 0 && msg == openWndMsg {
		showWindow(state)
		return 0
	}
	switch msg {
	case WM_APP_UPDATE:
		sess := state.session
		if sess != nil && wparam == sess.gen && wparam == state.gen {
			for _, u := range sess.take() {
				applyUpdate(state, u)
			}
		}
		return 0
	case WM_APP_DO:
		// One for each message: a box in the window waits for its answer in here, and the next ones go on meanwhile.
		state.doMu.Lock()
		if len(state.do) == 0 {
			state.doMu.Unlock()
			return 0
		}
		f := state.do[0]
		state.do = state.do[1:]
		more := len(state.do) > 0
		state.doMu.Unlock()
		if more { // also when Windows had no room for one of their messages
			postMessage.Call(state.hwnd, WM_APP_DO, 0, 0)
		}
		safe.Do(appLog, "task", f)
		pushWindow(state)
		return 0
	case WM_USER:
		switch lparam {
		case WM_RBUTTONUP:
			if state.winFail != "" {
				showFullMenu(state, state.winFail)
			} else {
				showSimpleMenu(state)
			}
		case WM_LBUTTONUP, NIN_BALLOONUSERCLICK:
			showWindow(state)
		}
		return 0
	case WM_RBUTTONUP:
		if state.winFail != "" {
			showFullMenu(state, state.winFail)
		} else {
			showSimpleMenu(state)
		}
	case WM_LBUTTONUP:
		showWindow(state)
	case WM_COMMAND:
		handleMenuCommand(state, int(uint16(wparam&0xffff)), nil)
		return 0
	case WM_DESTROY:
		postQuit.Call(0)
		return 0
	case 0x0016: // WM_ENDSESSION: Windows or the installer closes the app
		if wparam != 0 {
			postQuit.Call(0)
		}
		return 0
	}
	r, _, _ := defWindowProc.Call(hwnd, uintptr(msg), wparam, lparam)
	return r
}

func getState(hwnd uintptr) *appState {
	return stateStore[hwnd]
}

func applyUpdate(state *appState, u core.Update) {
	if u.Link == core.Offline && state.update.Link != core.Offline {
		appLog("[warn] server: no answer: %s", cmp.Or(u.Detail, u.Why))
	}
	state.update = u
	if u.Status != nil {
		state.status = u.Status
	}
	pushWindow(state)
	if u.Link == core.Live && state.upd.handled == "" {
		checkUpdates(state, false)
	}
}

// showTray shows the VPN on the icon, once the service was looked at.
func showTray(state *appState, ts TrayState) {
	if state.hwnd == 0 || !state.vpn.seen || ts == state.trayShows {
		return
	}
	state.trayShows = ts
	state.tray.Flags = NIF_MESSAGE | NIF_ICON | NIF_TIP
	if icon := state.icons[ts.Icon]; icon != 0 {
		state.tray.Icon = icon
	}
	CopyUTF16(state.tray.Tip[:], ts.Tip)
	shellNotify.Call(NIM_MODIFY, uintptr(unsafe.Pointer(&state.tray)))
}

// showSimpleMenu is the tray menu while the window works.
func showSimpleMenu(state *appState) {
	menu, _, _ := createPopup.Call()
	if menu == 0 {
		return
	}
	appendMenuItem(menu, MF_STRING|MF_GRAYED|MF_DISABLED, 0, StatusLine(state.update, state.status))
	appendMenuItem(menu, MF_STRING, 9026, "Open "+brand.This.Name)
	connectID, connectLabel, canConnect := cmdVPNUp, "Connect", false
	if st := state.vpn.status; st != nil && st.Phase == "active" {
		if st.Want {
			connectID, connectLabel, canConnect = cmdVPNDown, "Disconnect", true
		} else {
			connectID, connectLabel, canConnect = cmdVPNUp, "Connect", true
		}
	}
	flags := uintptr(MF_STRING)
	if !canConnect {
		flags |= MF_DISABLED | MF_GRAYED
	}
	appendMenuItem(menu, flags, uintptr(connectID), connectLabel)
	if u := &state.upd; u.with.Off() == "" {
		label := "Check for updates"
		if rel := u.newest(state.status); rel != nil && u.with.Newer(rel.Version) && !u.behind {
			label = "Install version " + MenuText(rel.Version)
		}
		appendMenuItem(menu, MF_STRING, 9020, label)
	}
	appendMenuItem(menu, MF_STRING, 9003, QuitLabel(state.vpn.status))
	var p point
	getCursor.Call(uintptr(unsafe.Pointer(&p)))
	setForeground.Call(state.hwnd)
	modal.Add(1)
	command, _, _ := trackPopup.Call(menu, TPM_RIGHTBUTTON|TPM_RETURNCMD, uintptr(p.X), uintptr(p.Y), 0, state.hwnd, 0)
	modal.Add(-1)
	destroyMenu.Call(menu)
	postMessage.Call(state.hwnd, WM_NULL, 0, 0)
	if command != 0 {
		handleMenuCommand(state, int(command), nil)
		pushWindow(state)
	}
}

// showFullMenu has everything the window has, for when the window is missing or failed.
func showFullMenu(state *appState, why string) {
	menu, _, _ := createPopup.Call()
	if menu == 0 {
		return
	}
	appendMenuItem(menu, MF_STRING|MF_GRAYED|MF_DISABLED, 0, StatusLine(state.update, state.status))
	if why != "" {
		appendMenuItem(menu, MF_STRING|MF_DISABLED|MF_GRAYED, 0, MenuText("No window: "+why))
	}

	appendMenuItem(menu, MF_SEPARATOR, 0, "")
	vpnMenu(state, menu)
	if line := ExitLine(withOwnExit(state.status, state.vpn.status), state.vpn.status); line != "" {
		appendMenuItem(menu, MF_STRING|MF_DISABLED|MF_GRAYED, 0, line)
	}
	exits, why := ExitChoices(withOwnExit(state.status, state.vpn.status), state.update.Link == core.Live)
	if sub, _, _ := createPopup.Call(); sub != 0 {
		grey := uintptr(0)
		if why == "" && state.exitBusy {
			why = "Changing..."
		}
		if why != "" {
			grey = MF_DISABLED | MF_GRAYED
			appendMenuItem(sub, MF_STRING|grey, 0, why)
			appendMenuItem(sub, MF_SEPARATOR, 0, "")
		}
		for i, c := range exits {
			appendMenuItem(sub, MF_STRING|grey, uintptr(9600+i), c.Text)
		}
		appendMenuItem(menu, MF_POPUP, sub, "Exit node")
	}

	appendMenuItem(menu, MF_SEPARATOR, 0, "")
	if state.settings.Address == "" {
		appendMenuItem(menu, MF_STRING, 9005, connectTitle+"...")
	} else {
		appendMenuItem(menu, MF_STRING, 9001, "Open "+brand.This.Name)
	}
	appendMenuItem(menu, MF_STRING, 9004, StartupLabel(startupEnabled(state.settings)))
	if state.update.Link == core.Refused || state.update.Link == core.BadCert {
		appendMenuItem(menu, MF_STRING, 9006, "Sign in again...")
	}
	updateMenu(state, menu)
	appendMenuItem(menu, MF_STRING, 9010, "About")
	appendMenuItem(menu, MF_STRING, 9002, "Sign out...")
	appendMenuItem(menu, MF_STRING, 9003, QuitLabel(state.vpn.status))

	var p point
	getCursor.Call(uintptr(unsafe.Pointer(&p)))
	setForeground.Call(state.hwnd)
	modal.Add(1)
	command, _, _ := trackPopup.Call(menu, TPM_RIGHTBUTTON|TPM_RETURNCMD, uintptr(p.X), uintptr(p.Y), 0, state.hwnd, 0)
	modal.Add(-1)
	destroyMenu.Call(menu)
	postMessage.Call(state.hwnd, WM_NULL, 0, 0)
	if command != 0 {
		handleMenuCommand(state, int(command), exits)
		pushWindow(state)
	}
}

func handleMenuCommand(state *appState, command int, exits []ExitChoice) {
	defer pushWindow(state)
	if i := command - 9600; i >= 0 && i < len(exits) {
		if !exits[i].Current {
			setExit(state, exits[i].Name)
		}
		return
	}
	switch command {
	case 9020:
		checkUpdates(state, true)
	case 9021:
		setAutoUpdate(state, state.settings.NoAutoUpdate)
	case 9026:
		showWindow(state)
	case 9001:
		openServer(state)
	case 9002:
		disconnect(state)
	case 9003:
		quit(state)
	case 9004:
		if err := setStartup(state, !startupEnabled(state.settings)); err != nil {
			tellBox(err.Error(), brand.This.Name)
		}
	case 9005:
		connectPC(state)
	case 9006:
		signInAgain(state)
	case 9010:
		showAbout(state)
	default:
		vpnCommand(state, command)
	}
}

// openServer opens the server's web page, where everything but this PC's own VPN is done.
func openServer(state *appState) {
	if state.settings.Address == "" {
		connectPC(state)
		return
	}
	if url, err := core.PageURL(state.settings.Address, "/app"); err == nil {
		openInBrowser(url)
	}
}

func openInBrowser(url string) {
	op, _ := syscall.UTF16PtrFromString("open")
	target, err := syscall.UTF16PtrFromString(url)
	if err != nil {
		return
	}
	shellExecute.Call(0, uintptr(unsafe.Pointer(op)), uintptr(unsafe.Pointer(target)), 0, 0, 1)
	runtime.KeepAlive(op)
	runtime.KeepAlive(target)
}

func showBalloon(state *appState, title, body string) {
	show(state, toast.Note{ID: "tray:" + title, Group: "tray", Title: title, Body: body})
}

// show shows a toast, or a balloon when toasts do not work. A click opens the window.
func show(state *appState, note toast.Note) {
	if state.toastReady {
		err := toast.Show(state.toastApp, note)
		if err == nil {
			return
		}
		appLog("notifications: a notification could not be shown: %v", err)
	}
	state.tray.Flags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_INFO
	CopyUTF16(state.tray.InfoTitle[:], note.Title)
	CopyUTF16(state.tray.Info[:], note.Body)
	state.tray.TimeoutVersion = 10
	state.tray.InfoFlags = 1
	shellNotify.Call(NIM_MODIFY, uintptr(unsafe.Pointer(&state.tray)))
	// NIF_INFO belongs to this call only.
	state.tray.Flags = NIF_MESSAGE | NIF_ICON | NIF_TIP
	state.tray.InfoFlags = 0
	clear(state.tray.Info[:])
	clear(state.tray.InfoTitle[:])
}

func checkCertificate(state *appState) {
	sha := strings.TrimSpace(state.update.CertSHA256)
	if !confirmCert(state.settings.Address, sha) {
		return
	}
	if err := trustCertificate(state, sha); err != nil {
		tellBox(err.Error(), brand.This.Name+" certificate")
	}
}

// trustCertificate pins a certificate the person has said yes to, and connects with it.
func trustCertificate(state *appState, sha string) error {
	settings := state.settings
	settings.PinSHA256 = sha
	if err := core.SaveSettings(settings); err != nil {
		return err
	}
	state.settings = settings
	if !hasToken(state) && !state.vpn.status.There() {
		openSetup(state, newPC, false)
		return nil
	}
	restartClient(state)
	return nil
}

// quit switches the VPN off as well: after it nothing of this app is at work any more, not the adapter, not its DNS servers
// and no hold on the internet.
func quit(state *appState) {
	if err := letGo(ask); err != nil {
		tellBox("The VPN could not be switched off, so the app stays open. "+sentence(err.Error()), vpnTitle)
		return
	}
	postQuit.Call(0)
}

// disconnect signs out: this PC's connection and everything it knows of the server go, and the page that connects it is back.
func disconnect(state *appState) {
	if state.vpn.changing.Load() || state.setup != nil {
		tellBox("The VPN is being changed right now. Try again in a minute.", "Sign out")
		return
	}
	if !askBox("Sign out on this PC?\n\nThe VPN is switched off, and this PC's connection is deleted. To connect again you need the server, your name and your password.",
		"Sign out", "Sign out", "Cancel", true) {
		return
	}
	if win.Installed() {
		out, err := ask(wire.Request{Op: wire.OpForget})
		if err != nil {
			tellBox("The VPN could not be switched off, so nothing was deleted. "+sentence(err.Error()), "Sign out")
			return
		}
		state.vpn.status = out.Status
	}
	if state.settings.Address != "" {
		if err := state.vault.Delete(state.settings.Address); err != nil {
			tellBox(err.Error(), "Sign out")
			return
		}
	}
	stopClient(state)
	_ = os.Remove(filepath.Join(dataDir(), "alerts.json")) // a list that versions before 4.0 kept
	state.settings = core.Settings{NoAutoUpdate: state.settings.NoAutoUpdate, FailedUpdate: state.settings.FailedUpdate, UpdateSeen: state.settings.UpdateSeen, NoStartup: state.settings.NoStartup, NoVPNSetup: state.settings.NoVPNSetup}
	if err := core.SaveSettings(state.settings); err != nil {
		tellBox(err.Error(), "Sign out")
	}
	state.status = nil
	state.update = core.Update{Link: core.Connecting}
	connectPC(state)
}
