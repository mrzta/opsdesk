package ui

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/payload"
	"wintray/internal/safe"
	"wintray/internal/toast"
	"wintray/internal/vpn/win"
	"wintray/internal/vpn/wire"
)

// vpnState belongs to the UI thread, except changing.
type vpnState struct {
	status   *wire.Status // nil: the service is not there
	changing atomic.Bool
	declined string            // what the person said no to, so it is not asked every minute
	asking   bool              // the question about wider settings is open
	seen     bool              // the service was looked at
	replaced bool              // an imported key was tried to be replaced in this run
	exits    map[string]string // the public addresses of exit nodes, as far as the server told them
	news     string            // said once all traffic goes through the VPN: an exit node that was just chosen
	newsTill time.Time
	checking bool // for leaks
	outage   outage

	connectedAt int64 // unix time the VPN came up, 0 when not connected
	logSet      bool
	logUp       bool

	leakChecked     bool
	leakAt          int64
	leakLine        string
	leakDNS         string
	leakDNSBlocked  bool
	leakIPv6Blocked bool
	leakIPv6Unknown bool
	leakNameRules   bool
}

var (
	getOpenFileName = syscall.NewLazyDLL("comdlg32.dll").NewProc("GetOpenFileNameW")
	vpnTitle        = brand.This.Full
)

func serviceAnswers() bool {
	if !win.Installed() {
		return false
	}
	r, err := win.Ask(wire.Request{Op: wire.OpStatus})
	return err == nil && r.Status != nil
}

// ask sends one request and turns a no into an error.
func ask(r wire.Request) (wire.Response, error) {
	out, err := win.Ask(r)
	if err == nil && out.Error != "" {
		err = errors.New(out.Error)
	}
	return out, err
}

// vpnHost is the server's address inside the VPN for one request. While this app's VPN is only being made anew, as when the exit node
// changes, it waits: nobody outside knows this PC, and names can't be looked up then. "" when there is no VPN of this app.
func vpnHost(ctx context.Context) string {
	for {
		if host := serverInVPN(); host != "" {
			return host
		}
		if out, err := ask(wire.Request{Op: wire.OpStatus}); err != nil || !out.Status.There() || !out.Status.Want {
			return ""
		}
		select {
		case <-ctx.Done():
			return ""
		case <-time.After(200 * time.Millisecond):
		}
	}
}

type openFileName struct {
	Size            uint32
	Owner, Instance uintptr
	Filter          *uint16
	CustomFilter    *uint16
	MaxCustFilter   uint32
	FilterIndex     uint32
	File            *uint16
	MaxFile         uint32
	FileTitle       *uint16
	MaxFileTitle    uint32
	InitialDir      *uint16
	Title           *uint16
	Flags           uint32
	FileOffset      uint16
	FileExtension   uint16
	DefExt          *uint16
	CustData        uintptr
	Hook            uintptr
	TemplateName    *uint16
	Reserved        uintptr
	Reserved2       uint32
	FlagsEx         uint32
}

// chooseConf lets the person pick their own WireGuard file and reads it. nil: they did not.
func chooseConf(owner uintptr) (s *wire.Settings, private string, err error) {
	buf := make([]uint16, 4096)
	filter, _ := syscall.UTF16FromString("WireGuard file (*.conf)")
	pattern, _ := syscall.UTF16FromString("*.conf")
	filter = append(append(filter, pattern...), 0)
	o := openFileName{Owner: owner, Filter: &filter[0], File: &buf[0], MaxFile: uint32(len(buf)), Title: ptr("Choose your WireGuard file"),
		Flags: 0x1000 | 0x800 | 0x4 | 0x8} // file and path must exist, no read-only box, keep the folder
	o.Size = uint32(unsafe.Sizeof(o))
	modal.Add(1)
	r, _, _ := getOpenFileName.Call(uintptr(unsafe.Pointer(&o)))
	modal.Add(-1)
	runtime.KeepAlive(&o)
	if r == 0 {
		return nil, "", nil
	}
	f, err := os.Open(syscall.UTF16ToString(buf))
	if err != nil {
		return nil, "", errors.New("the file could not be read")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, wire.MaxMessage))
	if err != nil {
		return nil, "", errors.New("the file could not be read")
	}
	return wire.ParseConf(string(data))
}

// runVPN looks at the service every few seconds and brings the server's settings every minute.
func runVPN(state *appState) {
	go safe.Loop(appLog, "vpn status", nil, func() {
		for i := 0; ; i++ {
			var st *wire.Status
			if win.Installed() {
				if r, err := win.Ask(wire.Request{Op: wire.OpStatus}); err == nil {
					st = r.Status
				}
			}
			sync := i%12 == 3
			post(state, func() {
				state.vpn.status = st
				updateFailed(state, st)
				replaced(state, st)
				noteVPNState(state, st)
				exitReady(state)
				seenVPN(state)
				tendExit(state)
				tendShare(state)
				tendPeers(state)
				if sync {
					syncVPN(state)
				}
				pushWindow(state)
			})
			if st != nil && st.Want && !st.Connected { // someone is waiting for it
				time.Sleep(time.Second)
				continue
			}
			time.Sleep(5 * time.Second)
		}
	})
}

// syncVPN fetches this PC's settings and hands them to the service, which checks them.
func syncVPN(state *appState) {
	st := state.vpn.status
	if st == nil || st.Phase != "active" || state.status == nil || state.update.Link != core.Live || state.status.Me.Scope != "manage" {
		return
	}
	if st.Imported {
		if !state.vpn.replaced && st.Connected && state.setup == nil {
			state.vpn.replaced = true
			replaceKey(state)
		}
		return
	}
	client, err := tokenClient(state)
	if err != nil || state.vpn.changing.Swap(true) {
		return
	}
	go func() {
		defer state.vpn.changing.Store(false)
		defer safe.Recover(appLog, "vpn settings")
		defer client.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		reply, err := client.VPNSettings(ctx)
		if err != nil {
			return // the server's own error is in its log; the VPN keeps its settings
		}
		out, err := ask(wire.Request{Op: wire.OpApply, Settings: &reply.Settings})
		if err != nil {
			appLog("vpn: the server's new settings were not used: %v", err) // the service says why in its status
			return
		}
		if len(out.Wider) == 0 {
			return
		}
		asked := strings.Join(out.Wider, " ")
		post(state, func() {
			if state.vpn.asking || state.vpn.declined == asked {
				return
			}
			state.vpn.asking = true // the box lets later looks run: they must not open another
			yes := askBox(WiderPrompt(out.Wider), "The server wants to change what the VPN carries", "Allow", "Do not allow", true)
			state.vpn.asking = false
			if !yes {
				state.vpn.declined = asked
				if state.vpn.news != "" {
					state.vpn.news = ""
					showBalloon(state, "Exit node not used", "It is saved, but this PC does not send its internet through the VPN, because you did not allow that.")
				}
				return
			}
			safe.Go(appLog, "vpn widen", func() {
				// The person said yes: when it does not happen they must hear why.
				if _, err := ask(wire.Request{Op: wire.OpApply, Settings: &reply.Settings, Widen: true}); err != nil {
					appLog("vpn: the wider settings were not used: %v", err)
					post(state, func() { tellBox(err.Error(), vpnTitle) })
				}
			})
		})
	}()
}

const (
	cmdVPNSetup = 9030 + iota
	cmdVPNUp
	cmdVPNDown
	cmdVPNKill
	cmdVPNRemoveOld
	cmdVPNImport
	cmdVPNLeaks
	cmdVPNCheck
)

func vpnMenu(state *appState, menu uintptr) {
	st := state.vpn.status
	line, detail := VPNLine(st, time.Now())
	appendMenuItem(menu, MF_STRING|MF_DISABLED|MF_GRAYED, 0, line)
	if detail != "" {
		appendMenuItem(menu, MF_STRING|MF_DISABLED|MF_GRAYED, 0, detail)
	}
	if state.vpn.changing.Load() && state.setup == nil && (st == nil || st.Phase != "active") {
		return
	}
	switch {
	case st == nil || st.Phase == "idle":
		if win.Installed() {
			appendMenuItem(menu, MF_STRING, cmdVPNSetup, "Use this app for the VPN...")
			appendMenuItem(menu, MF_STRING, cmdVPNImport, "Import a WireGuard file...")
		}
	case st.Phase == "active":
		if st.Want {
			appendMenuItem(menu, MF_STRING, cmdVPNDown, "Disconnect the VPN")
		} else {
			appendMenuItem(menu, MF_STRING, cmdVPNUp, "Connect the VPN")
		}
		if st.Old != "" {
			appendMenuItem(menu, MF_STRING, cmdVPNRemoveOld, "Remove WireGuard...")
		}
	}
	if st != nil {
		protectionMenu(state, menu)
	}
}

func protectionMenu(state *appState, menu uintptr) {
	sub, _, _ := createPopup.Call()
	if sub == 0 {
		return
	}
	const grey = MF_STRING | MF_DISABLED | MF_GRAYED
	if state.vpn.status.Protection == nil {
		appendMenuItem(sub, grey, 0, "Update the VPN part first")
	} else {
		leaks, kill, notes := ProtectionLines(state.vpn.status)
		appendMenuItem(sub, MF_STRING, cmdVPNLeaks, leaks)
		appendMenuItem(sub, MF_STRING, cmdVPNKill, kill)
		for _, n := range notes {
			appendMenuItem(sub, grey, 0, n)
		}
		appendMenuItem(sub, MF_SEPARATOR, 0, "")
		if state.vpn.checking {
			appendMenuItem(sub, grey, 0, "Checking for leaks...")
		} else {
			appendMenuItem(sub, MF_STRING, cmdVPNCheck, "Check for leaks")
		}
	}
	appendMenuItem(menu, MF_POPUP, sub, "Protection")
}

func noteVPNState(state *appState, st *wire.Status) {
	noteOutage(state, st)
	noteVPNLog(state, st)
	if st != nil && st.Phase == "active" && st.Want && st.Connected {
		if state.vpn.connectedAt == 0 {
			state.vpn.connectedAt = time.Now().Unix()
			if state.update.Link == core.Offline {
				restartClient(state) // the server is in reach again: do not sit out the long wait
			}
		}
	} else {
		state.vpn.connectedAt = 0
	}
}

func vpnWhy(st *wire.Status) string {
	switch {
	case st == nil:
		return "the VPN service did not answer"
	case st.Message != "":
		return st.Message
	case st.Protection != nil && st.Protection.Blocking:
		return "the internet is blocked"
	case st.Phase != "active":
		return "the VPN part is " + st.Phase
	case st.Want && !st.Connected:
		return "the connection was lost"
	}
	return "disconnected"
}

// noteVPNLog writes only when the VPN really changes: connected, or disconnected and why.
func noteVPNLog(state *appState, st *wire.Status) {
	up := st != nil && st.Phase == "active" && st.Want && st.Connected
	askedOff := st != nil && st.Phase == "active" && !st.Want
	v := &state.vpn
	if !v.logSet {
		v.logSet, v.logUp = true, up
		switch {
		case up:
			state.logf("[info] vpn: connected")
		case askedOff:
			state.logf("[info] vpn: disconnected")
		case st != nil && st.Phase == "active" && st.Want:
			state.logf("[warn] vpn: connecting: %s", vpnWhy(st))
		}
		return
	}
	if v.logUp == up {
		return
	}
	v.logUp = up
	switch {
	case up:
		state.logf("[info] vpn: connected")
	case askedOff:
		state.logf("[info] vpn: disconnected")
	default:
		state.logf("[warn] vpn: disconnected: %s", vpnWhy(st))
	}
}

// noteOutage tells when this PC's VPN drops and when it is back: always the same notification, so
// each takes the place of the one before.
func noteOutage(state *appState, st *wire.Status) {
	if st == nil {
		return // the service is restarting, for an update of the app for example
	}
	const group, id = "vpn", "vpn-outage"
	news := state.vpn.outage.look(time.Now(), st.Want, st.Phase == "active" && st.Connected, st.Protection != nil && st.Protection.Blocking)
	switch news {
	case outageNothing:
		return
	case outageOver:
		if state.toastReady {
			_ = toast.Remove(state.toastApp, group, id)
		}
		return
	}
	note := OutageNote(news, st)
	n := toast.Note{ID: id, Group: group, Title: note.Title, Body: note.Body, Urgent: news == outageBlocked, Silent: news == outageBack}
	if news != outageBack {
		n.Buttons = []toast.Button{{Text: "Open VPN"}}
	}
	show(state, n)
}

// checkLeaks tries it out from here, an ordinary program, and shows one line.
func checkLeaks(state *appState) {
	if state.vpn.checking {
		return
	}
	state.vpn.checking = true
	pushWindow(state)
	go func() {
		defer safe.Catch(appLog, "check leaks", afterFault(state, func(err error) {
			state.vpn.checking = false
			showBalloon(state, "Check for leaks", err.Error())
			pushWindow(state)
		}))
		var st *wire.Status
		if r, err := win.Ask(wire.Request{Op: wire.OpStatus}); err == nil {
			st = r.Status
		}
		var ours []string
		if st != nil && st.Protection != nil {
			ours = st.Protection.Servers
		}
		found := win.FindLeaks(ours)
		line := LeakLine(st, found.Around, found.DNSBlocked, found.IPv6Blocked, found.IPv6Unknown, found.NameRules, found.DNS)
		post(state, func() {
			state.vpn.checking = false
			state.vpn.leakChecked = true
			state.vpn.leakAt = time.Now().Unix()
			state.vpn.leakLine = line
			state.vpn.leakDNS = found.DNS
			state.vpn.leakDNSBlocked = found.DNSBlocked
			state.vpn.leakIPv6Blocked = found.IPv6Blocked
			state.vpn.leakIPv6Unknown = found.IPv6Unknown
			state.vpn.leakNameRules = found.NameRules
			if !state.vpnPageInFront() { // else the line is on the page
				showBalloon(state, "Check for leaks", line)
			}
			pushWindow(state)
		})
	}()
}

// exitReady tells of a new exit node once this PC really sends its internet there.
func exitReady(state *appState) {
	v := &state.vpn
	if v.news == "" {
		return
	}
	if time.Now().After(v.newsTill) {
		v.news = ""
		showBalloon(state, "Exit node saved", "This PC does not use it yet. Look at the VPN in this menu.")
		return
	}
	if st := v.status; st != nil && st.Connected && (st.Protection == nil || !st.Protection.Partial) {
		if !state.vpnPageInFront() {
			showBalloon(state, "Exit node", v.news)
		}
		v.news = ""
	}
}

func vpnRequest(state *appState, r wire.Request) {
	go func() {
		defer safe.Catch(appLog, "vpn request", afterFault(state, func(err error) {
			tellBox(err.Error(), vpnTitle)
		}))
		out, err := ask(r)
		if out.Status != nil { // the next menu shows it already
			post(state, func() {
				state.vpn.status = out.Status
				noteVPNState(state, out.Status)
				pushWindow(state)
			})
		}
		if err != nil {
			post(state, func() { tellBox(err.Error(), vpnTitle) })
		}
	}()
}

func setLeaks(state *appState, on bool) {
	if state.vpn.status == nil || state.vpn.status.Protection == nil {
		return
	}
	if state.vpn.status.Exit != "" && !on {
		showBalloon(state, "DNS leak protection stays on", "While this PC connects straight to an exit node, names are only asked there.")
		pushWindow(state)
		return
	}
	if state.vpn.status.Protection.DNS == on {
		return
	}
	vpnRequest(state, wire.Request{Op: wire.OpLeaks, On: on})
}

func setKillSwitch(state *appState, on bool) {
	if state.vpn.status == nil || state.vpn.status.Protection == nil {
		return
	}
	p := state.vpn.status.Protection
	if p.Kill == on {
		return
	}
	if on && !askBox(KillPrompt(p), vpnTitle, "Switch it on", "Cancel", true) {
		return
	}
	vpnRequest(state, wire.Request{Op: wire.OpBlock, On: on})
}

func vpnCommand(state *appState, command int) {
	switch command {
	case cmdVPNSetup:
		openSetup(state, moveVPN, false)
	case cmdVPNImport:
		openSetup(state, fromFile, false)
	case cmdVPNUp:
		vpnRequest(state, wire.Request{Op: wire.OpUp})
	case cmdVPNDown:
		vpnRequest(state, wire.Request{Op: wire.OpDown})
	case cmdVPNKill, cmdVPNLeaks:
		if state.vpn.status == nil || state.vpn.status.Protection == nil {
			return
		}
		p := state.vpn.status.Protection
		if command == cmdVPNLeaks {
			setLeaks(state, !p.DNS)
			return
		}
		setKillSwitch(state, !p.Kill)
	case cmdVPNCheck:
		checkLeaks(state)
	case cmdVPNRemoveOld:
		openInstalledApps()
	}
}

// openInstalledApps opens Windows' own list. This app never uninstalls WireGuard itself.
func openInstalledApps() {
	op, target := ptr("open"), ptr("ms-settings:appsfeatures")
	shellExecute.Call(0, uintptr(unsafe.Pointer(op)), uintptr(unsafe.Pointer(target)), 0, 0, 1)
	runtime.KeepAlive(op)
	runtime.KeepAlive(target)
}

func showAbout(state *appState) {
	if !askBox(AboutText(state.status), "About "+brand.This.Full, "Show the licences", "OK", true) {
		return
	}
	dir, system := dataDir(), windowsDir()
	path := filepath.Join(dir, "licences.txt")
	err := errors.New("the app's folder or Windows' folder is not known")
	if dir != "" && system != "" {
		if err = os.MkdirAll(dir, 0o700); err == nil {
			if err = os.WriteFile(path, []byte(payload.Licenses()), 0o600); err == nil {
				err = startDetached(filepath.Join(system, "notepad.exe"), dir, []string{path})
			}
		}
	}
	if err != nil {
		appLog("about: the licences could not be shown: %v", err)
		tellBox("The licences could not be opened.", "About "+brand.This.Full)
	}
}

func windowsDir() string {
	dir, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return ""
	}
	return dir
}
