//go:build windows

package ui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"wintray/brand"
	"wintray/internal/agent"
	"wintray/internal/core"
	"wintray/internal/desk/bridge"
	"wintray/internal/logfile"
	"wintray/internal/logship"
	"wintray/internal/safe"
	"wintray/internal/toast"
	"wintray/internal/vpn/win"
	"wintray/internal/vpn/wire"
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
	settings        core.Settings
	vault           core.Vault
	status          *core.Status
	update          core.Update
	icons           map[string]uintptr
	hwnd            uintptr
	tray            notifyIcon
	balloonPath     string    // what a click on the last balloon opens
	announced       announced // alerts already notified
	checkingUpdates bool      // "Check now" for Windows updates is running
	session         *session
	gen             uintptr
	news            core.News

	recent []RecentAlert
	manage manager
	upd    updates

	vpn      vpnState
	exitBusy bool
	doMu     sync.Mutex
	do       []func() // run on the UI thread

	setup     *setupRun // the open setup window
	installed bool      // started from the installer's last page

	exe                string
	toastApp           toast.App
	toastReady         bool
	notificationReason string

	win      *windowHost
	winFail  string
	winNoVPN bool // the window has the full app, but the VPN page could not start

	appLog      *logfile.Logger
	deskLimiter bridge.Limiter
	deskHeld    bool
	deskBusy    bool
	earlyPlace  string

	logAuth atomic.Pointer[logAuth]
	shipper *logship.Shipper
}

// logAuth is the latest server scope and device name, safe for the log sender's goroutine.
type logAuth struct {
	scope  string
	device string
}

// manager is the agent's side of the tray. Everything but queue belongs to the UI thread.
type manager struct {
	agent  agent.Agent // one for the whole run, so a job id is never run twice
	cancel context.CancelFunc
	done   chan struct{} // closed when the latest Run has returned
	shown  agent.State
	mu     sync.Mutex
	queue  []agent.State
}

// menuSnap is what the open menu pointed at, in case an update arrives while it is open.
type menuSnap struct {
	alerts  []core.Alert
	devices []DeviceItem
	recent  []RecentAlert
	exits   []ExitChoice
}

func recentFile() string {
	if dir := dataDir(); dir != "" {
		return filepath.Join(dir, "alerts.json")
	}
	return ""
}

func startAgent(state *appState) {
	m := &state.manage
	if m.cancel != nil {
		return
	}
	token, err := state.vault.Load(state.settings.Address)
	if err != nil || token == "" {
		return
	}
	client, err := core.New(state.settings, token)
	if err != nil {
		m.agent.Log.Printf("managing not started: %s", err)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	prev, done := m.done, make(chan struct{})
	m.cancel, m.done, m.shown = cancel, done, agent.State{}
	go func() {
		defer close(done)
		if prev != nil {
			<-prev
		}
		if ctx.Err() != nil {
			return
		}
		m.agent.Client = client
		// Run logs why it stopped; after a fault it starts again, a little later each time.
		safe.Loop(m.agent.Log.Printf, "managing", ctx.Done(), func() { _ = m.agent.Run(ctx) })
	}()
}

// stopAgent cuts everything at once: the stream, the jobs and the terminals.
func stopAgent(state *appState) {
	m := &state.manage
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	m.shown = agent.State{}
}

// syncAgent starts or stops managing after a status update.
func syncAgent(state *appState, u core.Update) {
	switch {
	case !state.settings.Manage || u.Link == core.Refused || u.Link == core.BadCert:
		stopAgent(state)
	case u.Link == core.Live && u.Status != nil:
		if u.Status.Me.Scope == "manage" {
			startAgent(state)
		} else {
			stopAgent(state)
		}
	}
}

// manageOff switches managing off and remembers it.
func manageOff(state *appState) {
	stopAgent(state)
	if !state.settings.Manage {
		return
	}
	state.settings.Manage = false
	if err := core.SaveSettings(state.settings); err != nil {
		messageBoxText(err.Error(), brand.This.Name, MB_OK|MB_ICONWARNING)
	}
	state.manage.agent.Log.Printf("switched off")
}

func toggleManage(state *appState) {
	if state.settings.Manage {
		manageOff(state)
		return
	}
	if _, ok := ManageItem(false, state.status); !ok {
		return
	}
	address := state.settings.Address
	if messageBoxText(ManagePrompt(address, agent.IsElevated()), brand.This.Name, MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING) != IDYES {
		return
	}
	if state.settings.Address != address {
		return
	}
	settings := state.settings
	settings.Manage = true
	if err := core.SaveSettings(settings); err != nil {
		messageBoxText(err.Error(), brand.This.Name, MB_OK|MB_ICONWARNING)
		return
	}
	state.settings = settings
	state.manage.agent.Log.Printf("switched on")
	syncAgent(state, state.update)
}

func applyAgentStates(state *appState) {
	m := &state.manage
	m.mu.Lock()
	queue := m.queue
	m.queue = nil
	m.mu.Unlock()
	if m.cancel == nil {
		return
	}
	for _, s := range queue {
		// Never muted: the person at the PC must know.
		if s.Terminals > m.shown.Terminals {
			showBalloon(state, "Terminal opened", "A terminal on this PC was opened from "+brand.This.Name+".", "")
		}
		if s.PowerAt > 0 && s.PowerAt != m.shown.PowerAt {
			mins := int(time.Until(time.Unix(s.PowerAt, 0)) / time.Minute)
			if mins < 1 {
				mins = 1
			}
			title, does := "Restart asked from ", "restarts"
			if s.PowerOff {
				title, does = "Shutdown asked from ", "shuts down"
			}
			showBalloon(state, title+brand.This.Name, fmt.Sprintf("This PC %s in about %d min%s. To cancel it, open %s, This PC's VPN.", does, mins, map[bool]string{true: "", false: "utes"}[mins == 1], brand.This.Name), "")
		}
		m.shown = s
	}
	refreshTray(state)
}

func mute(state *appState, until int64) {
	state.settings.MutedUntil = until
	if err := core.SaveSettings(state.settings); err != nil {
		messageBoxText(err.Error(), brand.This.Name, MB_OK|MB_ICONWARNING)
	}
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
	place, _ := bridge.ParseArgs(os.Args, toastScheme)

	exe, exeErr := os.Executable()
	if exeErr != nil {
		messageBoxText("Could not find where this program is running from.", brand.This.Name, MB_OK|MB_ICONERROR)
		return
	}
	var appLogger *logfile.Logger
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		dir := filepath.Join(local, brand.This.Folder)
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
		messageBoxText(err.Error(), brand.This.Name+" settings", MB_OK|MB_ICONWARNING)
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
			signalExistingWindow(place)
		}
		return
	}
	singleMutex = mutex
	logf("[info] app: started version %s", core.Version)
	preview := takeoverPreview(logf)
	oldAddress := ""
	if preview != nil {
		oldAddress = preview.oldAddress
	}
	if settings.Address == "" && oldAddress != "" {
		settings.Address = oldAddress
		if err := core.SaveSettings(settings); err != nil {
			logf("preview takeover: the address was not saved: %v", err)
		}
	}

	state := &appState{
		settings: settings,
		vault:    core.NewVault(),
		update:   core.Update{Link: core.Connecting},
		icons:    make(map[string]uintptr),
		exe:      exe,
		appLog:   appLogger,
	}
	startLogShip(state)
	defer func() {
		if state.shipper != nil {
			state.shipper.Close()
		}
	}()
	syncDeskAddress(state, state.settings.Address)
	state.toastApp = notificationApp(exe)
	if iconErr := toast.WriteIcon(state.toastApp.IconPath); iconErr != nil {
		if log := updateLogger(); log != nil {
			log.Printf("notifications: the icon could not be saved: %v", iconErr)
		}
		state.toastApp.IconPath = ""
	}
	if registerErr := toast.Register(state.toastApp); registerErr != nil {
		if log := updateLogger(); log != nil {
			log.Printf("notifications: could not set up the notification: %v", registerErr)
		}
	} else if allowed, why := toast.Allowed(state.toastApp); !allowed {
		state.notificationReason = why
		if log := updateLogger(); log != nil {
			log.Printf("[warn] notifications: %s", why)
		}
	} else {
		state.toastReady = true
	}
	state.installed = startedWith(wordInstalled)
	checkWindowAvailable(state)

	token := ""
	if state.settings.Address != "" {
		tok, loadErr := state.vault.Load(state.settings.Address)
		if loadErr != nil {
			messageBoxText(loadErr.Error(), brand.This.Name, MB_OK|MB_ICONWARNING)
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

	state.recent = LoadRecent(recentFile())
	state.manage.agent.Sys = agent.NewSystem()
	if dir := dataDir(); dir != "" {
		state.manage.agent.Log = &agent.Log{Path: filepath.Join(dir, "agent.log")}
	}
	state.manage.agent.OnChange = func(s agent.State) {
		state.manage.mu.Lock()
		state.manage.queue = append(state.manage.queue, s)
		state.manage.mu.Unlock()
		postMessage.Call(hwnd, WM_APP_AGENT, 0, 0)
	}

	state.icons["healthy"] = loadEmbeddedIcon("healthy")
	state.icons["warning"] = loadEmbeddedIcon("warning")
	state.icons["critical"] = loadEmbeddedIcon("critical")
	state.icons["unknown"] = loadEmbeddedIcon("not-connected")

	ts := TrayStateFor(state.update, state.status)
	state.tray = notifyIcon{
		Size:            uint32(unsafe.Sizeof(notifyIcon{})),
		Wnd:             hwnd,
		ID:              NOTIFY_ICON_UID,
		Flags:           NIF_MESSAGE | NIF_ICON | NIF_TIP,
		CallbackMessage: WM_USER,
		Icon:            state.icons[ts.Icon],
	}
	CopyUTF16(state.tray.Tip[:], ts.Tip)
	shellNotify.Call(NIM_ADD, uintptr(unsafe.Pointer(&state.tray)))

	if preview != nil && preview.canClean {
		go func() {
			defer safe.Catch(logf, "preview takeover", nil)
			preview.finish(logf)
		}()
	}
	if token != "" {
		startClient(state, token)
	}
	runUpdates(state)
	runVPN(state)
	back := state.settings.OpenAfterUpdate
	comeBack(state, false)
	if !quietStartup() && (!startedWith(wordUpdated) || back) { // an update in the background stays quiet
		showWindow(state)
	}
	if place != "" {
		handlePlace(state, place)
	} else if state.earlyPlace != "" {
		place, state.earlyPlace = state.earlyPlace, ""
		handlePlace(state, place)
	}

	pump(func(msg *winMsg) bool {
		return state.setup != nil && state.setup.win != nil && state.setup.win.takes(msg)
	})
	if r := state.setup; r != nil && r.cancel != nil {
		r.cancel() // the service goes back to the old connection, also when this is not in time
		time.Sleep(1500 * time.Millisecond)
	}
	destroyWindowHost(state)
	shellNotify.Call(NIM_DELETE, uintptr(unsafe.Pointer(&state.tray)))
	stopClient(state)
	stopAgent(state)
	if state.manage.done != nil {
		select {
		case <-state.manage.done:
		case <-time.After(3 * time.Second): // the job object still kills terminals on exit
		}
	}
}

func confirmCert(address, sha string) bool {
	if strings.TrimSpace(sha) == "" {
		messageBoxText("The server's certificate could not be read. Try again.", brand.This.Name+" certificate", MB_OK|MB_ICONWARNING)
		return false
	}
	r := messageBoxText(CertPrompt(address, sha), brand.This.Name+" certificate", MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING)
	return r == IDYES
}

func stopClient(state *appState) {
	state.gen++
	state.logAuth.Store(nil)
	if state.session != nil {
		state.session.cancel()
		state.session = nil
	}
}

// startLogShip starts sending the app's own log files to its OpsDesk server with logs.send.
// It waits quietly without a server, a token, or a token scope that may send.
func startLogShip(state *appState) {
	var sources []logship.FileSource
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		sources = append(sources, logship.FileSource{
			Name: "app", Path: filepath.Join(local, brand.This.Folder, "app.log"), Prefix: "a", Part: "app",
		})
	}
	if dir := dataDir(); dir != "" {
		sources = append(sources,
			logship.FileSource{Name: "agent", Path: filepath.Join(dir, "agent.log"), Prefix: "g", Part: "agent"},
			logship.FileSource{Name: "update", Path: filepath.Join(dir, "update.log"), Prefix: "u", Part: "app"},
		)
	}
	var svc *logship.ServiceSource
	if win.Installed() {
		svc = &logship.ServiceSource{
			Name: "service", Part: "vpn",
			Read: func(ctx context.Context, gen string, offset int64) ([]logship.RemoteLine, error) {
				if !win.Installed() {
					return nil, nil
				}
				type answer struct {
					r   wire.Response
					err error
				}
				ch := make(chan answer, 1)
				go func() {
					r, err := win.Ask(wire.Request{Op: wire.OpLog, LogGen: gen, LogOffset: offset})
					ch <- answer{r, err}
				}()
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case a := <-ch:
					if a.err != nil || a.r.Error != "" {
						return nil, nil
					}
					out := make([]logship.RemoteLine, 0, len(a.r.Logs))
					for _, l := range a.r.Logs {
						out = append(out, logship.RemoteLine{Gen: l.Gen, Offset: l.Offset, At: l.At, Text: l.Text})
					}
					return out, nil
				}
			},
		}
	}
	sh := logship.New(logship.Options{
		Version:   core.Version,
		Sources:   sources,
		Service:   svc,
		StatePath: logshipStatePath(),
		Auth: func() logship.Auth {
			settings, err := core.LoadSettings()
			if err != nil || settings.Address == "" {
				return logship.Auth{}
			}
			token, err := state.vault.Load(settings.Address)
			if err != nil || token == "" {
				return logship.Auth{}
			}
			a := logship.Auth{Settings: settings, Token: token}
			if l := state.logAuth.Load(); l != nil {
				a.Scope, a.Device = l.scope, l.device
			}
			return a
		},
	})
	state.shipper = sh
	sh.Start(context.Background())
}

func startClient(state *appState, token string) {
	stopClient(state)
	gen := state.gen
	ctx, cancel := context.WithCancel(context.Background())
	sess := &session{gen: gen, cancel: cancel}
	state.session = sess
	if state.hwnd != 0 {
		state.update = core.Update{Link: core.Connecting, Status: state.status}
		refreshTray(state)
	}
	client, err := core.New(state.settings, token)
	if err != nil {
		state.update = core.Update{Link: core.Offline, Status: state.status, Why: err.Error()}
		if state.hwnd != 0 {
			refreshTray(state)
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
		if wparam == 1 && state.balloonPath != "" { // a click on a notification
			clickedBalloon(state)
			return 0
		}
		if state.winFail == "" {
			showWindow(state)
		}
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
		state.doMu.Lock()
		todo := state.do
		state.do = nil
		state.doMu.Unlock()
		for _, f := range todo {
			safe.Do(appLog, "task", f) // one fault does not drop the others
		}
		pushWindow(state)
		return 0
	case WM_APP_AGENT:
		applyAgentStates(state)
		return 0
	case WM_USER:
		switch lparam {
		case WM_RBUTTONUP:
			if state.winFail != "" || state.winNoVPN {
				showFullMenu(state, state.winFail)
			} else {
				showSimpleMenu(state)
			}
		case WM_LBUTTONUP:
			if state.winFail != "" {
				openServer(state)
			} else {
				showWindow(state)
			}
		case NIN_BALLOONUSERCLICK:
			clickedBalloon(state)
		}
		return 0
	case WM_RBUTTONUP:
		if state.winFail != "" || state.winNoVPN {
			showFullMenu(state, state.winFail)
		} else {
			showSimpleMenu(state)
		}
	case WM_LBUTTONUP:
		if state.winFail != "" {
			openServer(state)
		} else {
			showWindow(state)
		}
	case WM_COMMAND:
		handleMenuCommand(state, int(uint16(wparam&0xffff)), menuSnap{})
		return 0
	case wmCopyData:
		return receivePlace(state, lparam)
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
	state.update = u
	if u.Status != nil {
		state.status = u.Status
		state.logAuth.Store(&logAuth{scope: u.Status.Me.Scope, device: u.Status.Me.Device})
	}
	refreshTray(state)
	syncAgent(state, u)
	if u.Link == core.Live && !state.upd.looked {
		checkUpdates(state, false)
	}
	if u.Link == core.Live && u.Status != nil && !containsMissing(u.Status.Missing, "alerts") {
		for _, id := range state.announced.prune(u.Status.Alerts, time.Now()) {
			if state.toastReady {
				_ = toast.Remove(state.toastApp, "alerts", id) // it may be gone already
			}
		}
	}
	fresh := state.news.Fresh(u)
	if len(fresh) > 0 {
		state.recent = AddRecent(state.recent, fresh, time.Now())
		SaveRecent(recentFile(), state.recent)
		if !Muted(state.settings.MutedUntil, time.Now()) {
			showNotification(state, fresh)
		}
	}
}

func refreshTray(state *appState) {
	ts := TrayStateFor(state.update, state.status)
	state.tray.Flags = NIF_MESSAGE | NIF_ICON | NIF_TIP
	if icon := state.icons[ts.Icon]; icon != 0 {
		state.tray.Icon = icon
	}
	if a := state.manage.shown; state.manage.cancel != nil && (a.Terminals > 0 || a.Changing > 0) {
		ts.Tip = Activity(a)
	}
	CopyUTF16(state.tray.Tip[:], ts.Tip)
	shellNotify.Call(NIM_MODIFY, uintptr(unsafe.Pointer(&state.tray)))
	pushWindow(state)
}

// showSimpleMenu is the tray menu while the window works.
func showSimpleMenu(state *appState) {
	menu, _, _ := createPopup.Call()
	if menu == 0 {
		return
	}
	appendMenuItem(menu, MF_STRING|MF_GRAYED|MF_DISABLED, 0, StatusLine(state.update, state.status))
	appendMenuItem(menu, MF_STRING, 9026, "Open "+brand.This.Name)
	appendMenuItem(menu, MF_STRING, 9001, "Open in the browser")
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
	appendMenuItem(menu, MF_STRING, 9003, "Quit")
	var p point
	getCursor.Call(uintptr(unsafe.Pointer(&p)))
	setForeground.Call(state.hwnd)
	modal.Add(1)
	command, _, _ := trackPopup.Call(menu, TPM_RIGHTBUTTON|TPM_RETURNCMD, uintptr(p.X), uintptr(p.Y), 0, state.hwnd, 0)
	modal.Add(-1)
	destroyMenu.Call(menu)
	postMessage.Call(state.hwnd, WM_NULL, 0, 0)
	if command != 0 {
		handleMenuCommand(state, int(command), menuSnap{})
		pushWindow(state)
	}
}

// showFullMenu is today's menu, used only when the window is missing or failed.
func showFullMenu(state *appState, why string) {
	menu, _, _ := createPopup.Call()
	if menu == 0 {
		return
	}
	appendMenuItem(menu, MF_STRING|MF_GRAYED|MF_DISABLED, 0, StatusLine(state.update, state.status))
	if why != "" {
		appendMenuItem(menu, MF_STRING|MF_DISABLED|MF_GRAYED, 0, MenuText("No window: "+why))
	}

	var alertsRaw []core.Alert
	missingAlerts := false
	if state.status != nil {
		alertsRaw = state.status.Alerts
		missingAlerts = containsMissing(state.status.Missing, "alerts")
	}
	alertLines, alertSnap, more, unknown := AlertMenu(alertsRaw, missingAlerts, 8)
	if unknown {
		if len(alertLines) > 0 {
			appendMenuItem(menu, MF_STRING|MF_DISABLED|MF_GRAYED, 0, alertLines[0])
		}
	} else {
		for i, line := range alertLines {
			appendMenuItem(menu, MF_STRING, uintptr(9100+i), line)
		}
		if more > 0 {
			appendMenuItem(menu, MF_STRING|MF_DISABLED|MF_GRAYED, 0, fmt.Sprintf("%d more", more))
		}
	}

	snap := menuSnap{alerts: alertSnap, devices: DeviceItems(state.status), recent: state.recent}
	deviceSummary, deviceLines := DeviceMenu(state.status)
	deviceMenu, _, _ := createPopup.Call()
	if deviceMenu != 0 {
		if len(snap.devices) == 0 {
			for _, line := range deviceLines {
				appendMenuItem(deviceMenu, MF_STRING|MF_DISABLED|MF_GRAYED, 0, line)
			}
		}
		for i, d := range snap.devices {
			appendMenuItem(deviceMenu, MF_STRING, uintptr(9200+i), d.Text)
		}
		appendMenuItem(menu, MF_POPUP, deviceMenu, deviceSummary)
	}
	for _, line := range ExitMenu(state.status) {
		appendMenuItem(menu, MF_STRING|MF_DISABLED|MF_GRAYED, 0, line)
	}
	if len(snap.recent) > 0 {
		if sub, _, _ := createPopup.Call(); sub != 0 {
			for i, r := range snap.recent {
				appendMenuItem(sub, MF_STRING, uintptr(9400+i), MenuText(time.Unix(r.At, 0).Format("2 Jan 15:04")+"  "+r.Title))
			}
			appendMenuItem(menu, MF_POPUP, sub, "Recent alerts")
		}
	}

	appendMenuItem(menu, MF_SEPARATOR, 0, "")
	vpnMenu(state, menu)
	if line := ExitLine(state.status, state.vpn.status); line != "" {
		appendMenuItem(menu, MF_STRING|MF_DISABLED|MF_GRAYED, 0, line)
	}
	choices, why := ExitChoices(state.status, state.update.Link == core.Live)
	snap.exits = choices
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
		for i, c := range choices {
			appendMenuItem(sub, MF_STRING|grey, uintptr(9600+i), c.Text)
		}
		appendMenuItem(menu, MF_POPUP, sub, "Exit node")
	}

	appendMenuItem(menu, MF_SEPARATOR, 0, "")
	label, enabled := ManageItem(state.settings.Manage, state.status)
	flags := uintptr(MF_STRING)
	if !enabled {
		flags |= MF_DISABLED | MF_GRAYED
	}
	appendMenuItem(menu, flags, 9007, label)
	if state.settings.Manage {
		activity := "Managing: waiting for " + brand.This.Name
		if state.manage.cancel != nil {
			activity = Activity(state.manage.shown)
		}
		appendMenuItem(menu, MF_STRING|MF_DISABLED|MF_GRAYED, 0, activity)
		if state.manage.shown.PowerAt > time.Now().Unix() {
			appendMenuItem(menu, MF_STRING, 9014, "Cancel restart or shutdown")
		}
		appendMenuItem(menu, MF_STRING, 9008, "Stop managing")
	}

	appendMenuItem(menu, MF_SEPARATOR, 0, "")
	if state.settings.Address == "" {
		appendMenuItem(menu, MF_STRING, 9005, connectTitle+"...")
	} else {
		appendMenuItem(menu, MF_STRING, 9001, "Open "+brand.This.Name)
	}
	if ThisPC(state.status) != "" {
		appendMenuItem(menu, MF_STRING, 9009, "Open this PC in "+brand.This.Name)
	}
	if Muted(state.settings.MutedUntil, time.Now()) {
		appendMenuItem(menu, MF_STRING, 9013, "Unmute notifications (muted until "+time.Unix(state.settings.MutedUntil, 0).Format("15:04")+")")
	} else if sub, _, _ := createPopup.Call(); sub != 0 {
		appendMenuItem(sub, MF_STRING, 9011, "For 1 hour")
		appendMenuItem(sub, MF_STRING, 9012, "Until tomorrow (8:00)")
		appendMenuItem(menu, MF_POPUP, sub, "Mute notifications")
	}
	appendMenuItem(menu, MF_STRING, 9004, StartupLabel(startupEnabled(state.settings)))
	if state.update.Link == core.Refused {
		appendMenuItem(menu, MF_STRING, 9005, "Enter a new token...")
	}
	if state.update.Link == core.BadCert {
		appendMenuItem(menu, MF_STRING, 9006, "Check the certificate...")
	}
	updateMenu(state, menu)
	appendMenuItem(menu, MF_STRING, 9010, "About")
	appendMenuItem(menu, MF_STRING, 9002, "Disconnect")
	appendMenuItem(menu, MF_STRING, 9003, "Quit")

	var p point
	getCursor.Call(uintptr(unsafe.Pointer(&p)))
	setForeground.Call(state.hwnd)
	modal.Add(1)
	command, _, _ := trackPopup.Call(menu, TPM_RIGHTBUTTON|TPM_RETURNCMD, uintptr(p.X), uintptr(p.Y), 0, state.hwnd, 0)
	modal.Add(-1)
	destroyMenu.Call(menu)
	postMessage.Call(state.hwnd, WM_NULL, 0, 0)
	if command != 0 {
		handleMenuCommand(state, int(command), snap)
		pushWindow(state)
	}
}

// cancelPower stops a restart or shutdown that the server asked for.
func cancelPower(state *appState) {
	go func() {
		defer safe.Catch(appLog, "cancel restart", afterFault(state, func(err error) {
			showBalloon(state, "Restart not cancelled", err.Error(), "")
		}))
		err := state.manage.agent.CancelPower()
		post(state, func() {
			if err != nil {
				showBalloon(state, "Restart not cancelled", err.Error(), "")
			} else {
				showBalloon(state, "Cancelled", "What "+brand.This.Name+" asked for was cancelled: this PC stays on.", "")
			}
		})
	}()
}

func handleMenuCommand(state *appState, command int, snap menuSnap) {
	defer pushWindow(state)
	alerts := snap.alerts
	if i := command - 9600; i >= 0 && i < len(snap.exits) {
		if !snap.exits[i].Current {
			setExit(state, snap.exits[i].Name)
		}
		return
	}
	if i := command - 9200; i >= 0 && i < len(snap.devices) {
		openPage(state, snap.devices[i].Path)
		return
	}
	if i := command - 9400; i >= 0 && i < len(snap.recent) {
		openPage(state, snap.recent[i].Path)
		return
	}
	if command >= 9100 && command < 9200 {
		index := command - 9100
		var alert core.Alert
		if alerts != nil {
			if index < 0 || index >= len(alerts) {
				return
			}
			alert = alerts[index]
		} else {
			if state.status == nil || index < 0 || index >= len(state.status.Alerts) {
				return
			}
			alert = state.status.Alerts[index]
		}
		path := alert.URL
		if path == "" {
			path = "/app"
		}
		openPage(state, path)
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
		postQuit.Call(0)
	case 9004:
		if err := setStartup(state, !startupEnabled(state.settings)); err != nil {
			messageBoxText(err.Error(), brand.This.Name, MB_OK|MB_ICONWARNING)
		}
	case 9005:
		openSetup(state, newPC, false)
	case 9006:
		checkCertificate(state)
	case 9007:
		toggleManage(state)
	case 9008:
		manageOff(state)
	case 9009:
		if path := ThisPC(state.status); path != "" {
			openPage(state, path)
		}
	case 9010:
		showAbout(state)
	case 9011, 9012:
		mute(state, MuteUntil(time.Now(), command == 9012).Unix())
	case 9013:
		mute(state, 0)
	case 9014:
		cancelPower(state)
	default:
		vpnCommand(state, command)
	}
}

func openServer(state *appState) {
	if state.settings.Address == "" {
		openSetup(state, newPC, false)
		return
	}
	openPage(state, "/app")
}

func openPage(state *appState, path string) {
	url, err := core.PageURL(state.settings.Address, path)
	if err != nil {
		return
	}
	op, _ := syscall.UTF16PtrFromString("open")
	target, err := syscall.UTF16PtrFromString(url)
	if err != nil {
		return
	}
	shellExecute.Call(
		0,
		uintptr(unsafe.Pointer(op)),
		uintptr(unsafe.Pointer(target)),
		0, 0,
		1,
	)
	runtime.KeepAlive(op)
	runtime.KeepAlive(target)
}

func showNotification(state *appState, alerts []core.Alert) {
	note, id, ids, ok := state.announced.trayNote(alerts, time.Now())
	if !ok {
		return
	}
	notify(state, "alerts", id, note.Title, note.Body, note.Path)
	state.announced.mark(time.Now(), ids...)
	state.announced.grouped(id)
}

func showBalloon(state *appState, title, body, path string) {
	notify(state, "tray", "tray:"+title, title, body, path)
}

// notify shows a toast, or a balloon when toasts do not work. path is the server page a click
// opens; "" opens Home.
func notify(state *appState, group, id, title, body, path string) {
	show(state, path, toast.Note{ID: id, Group: group, Title: title, Body: body})
}

// show is notify for a note with more to it; its Open is made from path.
func show(state *appState, path string, note toast.Note) {
	note.Open = PlaceFor(path)
	if state.toastReady {
		err := toast.Show(state.toastApp, note)
		if err == nil {
			return
		}
		if log := updateLogger(); log != nil {
			log.Printf("notifications: a notification could not be shown: %v", err)
		}
	}
	state.balloonPath = path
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
		messageBoxText(err.Error(), brand.This.Name+" certificate", MB_OK|MB_ICONWARNING)
	}
}

// trustCertificate pins a certificate the person has said yes to, and connects with it.
func trustCertificate(state *appState, sha string) error {
	stopAgent(state)
	settings := state.settings
	settings.PinSHA256 = sha
	settings.Manage = false // a different certificate needs a new yes
	if err := core.SaveSettings(settings); err != nil {
		return err
	}
	state.settings = settings
	if !hasToken(state) {
		openSetup(state, newPC, false)
		return nil
	}
	restartClient(state)
	return nil
}

func disconnect(state *appState) {
	answer := messageBoxText(
		"Disconnect "+brand.This.Name+"?\n\nThe token and the sign-in of this app are deleted on this PC. Revoke the app token under Settings, Security too.",
		"Disconnect",
		MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING,
	)
	if answer != IDYES {
		return
	}
	if state.settings.Address != "" {
		if err := state.vault.Delete(state.settings.Address); err != nil {
			messageBoxText(err.Error(), "Disconnect", MB_OK|MB_ICONWARNING)
			return
		}
	}
	stopClient(state)
	stopAgent(state)
	if state.shipper != nil {
		state.shipper.Forget()
	}
	_ = logship.RemoveState(logshipStatePath())
	state.recent = nil
	if path := recentFile(); path != "" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			appLog("disconnect: the list of recent alerts was not removed: %v", err)
		}
	}
	state.settings = core.Settings{NoAutoUpdate: state.settings.NoAutoUpdate, FailedUpdate: state.settings.FailedUpdate, NoStartup: state.settings.NoStartup, NoVPNSetup: state.settings.NoVPNSetup, Scheme: state.settings.Scheme}
	if err := core.SaveSettings(state.settings); err != nil {
		messageBoxText(err.Error(), "Disconnect", MB_OK|MB_ICONWARNING)
	}
	state.status = nil
	state.update = core.Update{Link: core.Connecting}
	state.news = core.News{}
	state.balloonPath = ""
	refreshTray(state)
	forgetFullApp(state)
	if state.setup != nil {
		state.setup.toStart(state)
		return
	}
	openSetup(state, newPC, false)
}
