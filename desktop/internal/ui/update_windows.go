//go:build windows

package ui

import (
	"cmp"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"
	"unsafe"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/desk/probe"
	"wintray/internal/safe"
	"wintray/internal/update"
	"wintray/internal/vpn/win"
	"wintray/internal/vpn/wire"
)

// updates belongs to the UI thread.
type updates struct {
	with            update.Updater
	at              time.Time     // last look, wall clock
	found           *core.Release // what GitHub said when the server could not
	listed          update.Source // what it lists since the last look: only that installs by itself
	asking          bool          // GitHub is asked by itself now
	missed          bool          // the last download by itself failed
	missedTold      string        // the version that was said for
	busy            bool          // downloading
	staged          *update.Staged
	handled         string // version already downloaded, offered or failed in this run
	installing      bool   // the service has the installer now
	told            bool   // a failed update was said in this run
	checking        bool   // the server is asked now
	said            string // what the last check by hand found
	began           time.Time
	behind          bool   // the window is older than the installed program, and restarting did not help
	pressed         bool   // the person asked for the install, so a wait is explained
	waiting         string // what a pressed update is waiting for
	foundLogged     string
	installedLogged string
}

func downloadDir() string { return filepath.Join(os.TempDir(), brand.This.Folder+"-update") }

// post runs f on the UI thread.
func post(state *appState, f func()) {
	state.doMu.Lock()
	state.do = append(state.do, f)
	state.doMu.Unlock()
	postMessage.Call(state.hwnd, WM_APP_DO, 0, 0)
}

// runUpdates looks every minute whether the hourly check is due or a downloaded version can be
// installed.
func runUpdates(state *appState) {
	state.upd.with, state.upd.began = update.New(core.Version), time.Now()
	update.Clean(downloadDir())
	go safe.Loop(appLog, "update timer", nil, func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for range t.C {
			post(state, func() {
				if time.Now().Round(0).Sub(state.upd.at) >= time.Hour {
					askGitHub(state)
				}
				installStaged(state, false)
			})
		}
	})
}

// say shows the answer to a check by hand: in the window, or in a box when there is only the menu.
func say(state *appState, text string) {
	state.upd.said = text
	if state.win == nil {
		tell(text)
	}
	pushWindow(state)
}

func tell(text string) {
	tellBox(text, brand.This.Name+" updates")
}

// noteUpdateFound records each newer version once, without logging every check.
func noteUpdateFound(state *appState, version string) {
	if version == "" || state.upd.foundLogged == version {
		return
	}
	state.upd.foundLogged = version
	state.logf("[info] update: found version %s", version)
}

// updateFailed says once why the last update did not work, and keeps it from repeating by itself.
func updateFailed(state *appState, st *wire.Status) {
	if st == nil || st.UpdateError == "" || state.upd.told || !state.upd.with.Newer(st.UpdateVersion) {
		return
	}
	state.upd.told, state.upd.installing = true, false
	known := state.settings.FailedUpdate == st.UpdateVersion // said in an earlier run
	if !known {
		state.logf("[error] update: version %s failed: %s", st.UpdateVersion, st.UpdateError)
		state.settings.FailedUpdate = st.UpdateVersion
		if err := core.SaveSettings(state.settings); err != nil {
			appLog("updates: the failed version was not saved, so it may be tried again: %v", err)
		}
	}
	state.upd.said = "Version " + st.UpdateVersion + " was not installed. " + st.UpdateError
	pushWindow(state)
	if !known {
		showBalloon(state, "Update not installed", st.UpdateError)
	}
}

// replaced starts this window again when the installed program is newer: the update is done, but
// this one stayed open. Once only, so that a program Windows could not replace makes no loop.
func replaced(state *appState, st *wire.Status) {
	u := &state.upd
	if st == nil || u.behind || !u.with.Newer(st.Version) {
		return
	}
	if u.installedLogged != st.Version {
		u.installedLogged = st.Version
		state.logf("[info] update: version %s installed", st.Version)
	}
	if startedWith(wordUpdated) && time.Since(u.began) < 2*time.Minute { // it just did
		u.behind, u.installing = true, false
		appLog("updates: version %s is installed, but this window is still %s", st.Version, core.Version)
		say(state, "Version "+st.Version+" is installed. Restart this PC to finish.")
		return
	}
	if modal.Load() > 0 || state.setup != nil || state.exitBusy || state.vpn.changing.Load() {
		return // looked at again in a few seconds
	}
	comeBack(state, state.win.OnScreen())
	cmd := exec.Command(state.exe, wordUpdated)
	cmd.Dir = filepath.Dir(state.exe)
	if err := cmd.Start(); err != nil {
		u.behind = true
		appLog("updates: the new version could not be started: %v", err)
		say(state, "Version "+st.Version+" is installed. Close this app and open it again.")
		return
	}
	_ = cmd.Process.Release()
	postQuit.Call(0)
}

// newest is the newest version known, from the server or from GitHub. nil: not known.
func (u *updates) newest(st *core.Status) *core.Release {
	out := u.found
	if st != nil && st.Tray != nil && st.Tray.Version != "" &&
		(out == nil || (update.Updater{Current: out.Version}).Newer(st.Tray.Version)) {
		out = st.Tray
	}
	return out
}

// looked takes over what GitHub lists. Asking it at all is so that an app that cannot reach its server still gets the version that helps.
func looked(state *appState, src update.Source, err error) {
	u := &state.upd
	if u.listed = src; err != nil { // for the button the last answer is good enough
		return
	}
	u.found = &core.Release{Version: src.Version, URL: src.URL}
	if s := u.staged; s != nil && s.Gone(src, u.pressed) {
		state.logf("[warn] update: version %s is not on the release page as it was, so it is not installed", s.Version)
		_ = os.Remove(s.Path)
		if u.pressed {
			say(state, "Version "+s.Version+" is not on the release page any more, so it was not installed.")
		}
		u.staged, u.handled, u.pressed, u.waiting = nil, "", false, ""
	}
	seen := update.Seen{}
	if u.with.Newer(src.Version) {
		seen = state.settings.UpdateSeen.Note(src)
	}
	if seen != state.settings.UpdateSeen {
		state.settings.UpdateSeen = seen
		if err := core.SaveSettings(state.settings); err != nil {
			appLog("updates: since when version %s is known was not saved, so it waits longer: %v", src.Version, err)
		}
	}
}

// ripe is whether that version may install by itself now.
func (u *updates) ripe(s core.Settings) bool {
	return u.with.Newer(u.listed.Version) && !s.NoAutoUpdate && s.FailedUpdate != u.listed.Version && s.UpdateSeen.Ripe(u.listed)
}

// askGitHub is the look the app takes by itself, every hour.
func askGitHub(state *appState) {
	u := &state.upd
	if u.with.Off() != "" || !win.Installed() || u.asking || u.checking || u.busy || u.installing {
		return
	}
	u.asking, u.at = true, time.Now().Round(0)
	go func() {
		defer safe.Catch(appLog, "ask for releases", afterFault(state, func(error) { u.asking = false }))
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		src, err := u.with.Published(ctx)
		post(state, func() {
			u.asking = false
			looked(state, src, err)
			if u.missed { // a download that was cut off gets another try
				u.missed, u.handled = false, ""
			}
			checkUpdates(state, false)
			pushWindow(state)
		})
	}()
}

// lookForUpdate is the button: the server looks for the newest version now, or else GitHub is asked.
func lookForUpdate(state *appState) {
	u := &state.upd
	if u.with.Off() != "" || u.checking || u.busy || u.staged != nil || u.installing {
		return
	}
	var client *core.Client
	if state.settings.Address != "" {
		if token, err := state.vault.Load(state.settings.Address); err == nil {
			client, _ = serverClient(state.settings, token)
		}
	}
	u.checking, u.said = true, ""
	pushWindow(state)
	go func() {
		defer safe.Catch(appLog, "look for update", afterFault(state, func(err error) {
			u.checking = false
			say(state, err.Error())
		}))
		var st *core.Status
		if client != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			st, _ = client.Newest(ctx)
			cancel()
		}
		var found *core.Release
		var src update.Source
		var err error
		if st == nil || st.TrayError != "" || st.Tray == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			if src, err = u.with.Published(ctx); err == nil {
				found = &core.Release{Version: src.Version, URL: src.URL}
			}
			cancel()
		} else {
			found = st.Tray
		}
		post(state, func() {
			u.checking = false
			if err == nil {
				if src.Version != "" {
					looked(state, src, nil)
				}
				u.found = found
				if u.with.Newer(found.Version) {
					noteUpdateFound(state, found.Version)
				}
			}
			say(state, UpdateAnswer(&core.Status{Tray: found}, err, core.Version, u.with.Newer))
		})
	}()
}

// checkUpdates looks at the newest release that is known. asked is the menu item:
// then every answer is shown.
func checkUpdates(state *appState, asked bool) {
	u := &state.upd
	if u.with.Off() != "" || !win.Installed() {
		if asked {
			why := u.with.Off()
			if why == "" {
				why = "this copy is not installed"
			}
			say(state, "This app cannot update itself: "+why+".")
		}
		return
	}
	rel := u.newest(state.status)
	if rel != nil && u.with.Newer(rel.Version) {
		noteUpdateFound(state, rel.Version)
	}
	switch {
	case rel == nil:
		if asked {
			lookForUpdate(state)
		}
		return
	case !u.with.Newer(rel.Version):
		if asked {
			say(state, UpdateAnswer(&core.Status{Tray: rel}, nil, core.Version, u.with.Newer))
		}
		return
	case u.staged != nil:
		if asked {
			installStaged(state, true)
		}
		return
	case u.busy || u.installing:
		if asked {
			u.pressed = true
			say(state, "The new version is installed as soon as this PC is idle.")
		}
		return
	}
	version, src := rel.Version, update.Source{Version: rel.Version, URL: rel.URL}
	if asked {
		if state.win == nil && !askBox("Install version "+version+"?\n\nThe VPN is away for some seconds, and nothing goes past it.", "", "Install", "Not now", false) {
			return
		}
		if u.busy || u.staged != nil {
			return // the check started it while the question was open
		}
	} else if u.handled == version {
		return
	} else if state.settings.NoAutoUpdate || state.settings.FailedUpdate == version {
		u.handled = version
		if !state.vpnPageInFront() { // that offers it already
			showBalloon(state, "Update available", "Version "+version+": open "+brand.This.Name+" and install it under Settings.")
		}
		return
	} else if !u.ripe(state.settings) || u.handled == u.listed.Version {
		return // GitHub is asked again within the hour
	} else {
		version, src = u.listed.Version, u.listed
	}
	u.handled, u.busy, u.said = version, true, ""
	u.pressed, u.waiting = u.pressed || asked, ""
	pushWindow(state)
	with := u.with
	go func() {
		defer safe.Catch(appLog, "download update", afterFault(state, func(err error) {
			u.busy = false
			say(state, err.Error())
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		staged, err := with.Fetch(ctx, src, downloadDir())
		post(state, func() {
			u.busy = false
			if err != nil {
				state.logf("[error] update: version %s failed: %v", version, err)
				if asked {
					say(state, err.Error())
				} else if u.missed = true; u.missedTold != version {
					u.missedTold = version
					showBalloon(state, "Update not installed", err.Error())
				}
				return
			}
			u.staged = staged
			installStaged(state, asked)
		})
	}()
}

// installStaged hands the downloaded installer to the service, unless this PC is in the middle
// of something. The installer closes this app; the service's program opens it again. asked is a
// press of the button: then, and from then on, a wait says why.
func installStaged(state *appState, asked bool) {
	u := &state.upd
	if u.staged == nil {
		return
	}
	if u.pressed = u.pressed || asked; !u.pressed && !u.staged.Same(u.listed) {
		return // the last look at the release page did not work, so it may have been taken back
	}
	if InUse(u.pressed, state.win.OnScreen(), untouched()) {
		return // looked at again in a minute
	}
	why := InstallWait(modal.Load() > 0, state.exitBusy, state.vpn.changing.Load())
	if why != "" { // tried again in a minute
		if !u.pressed {
			return
		}
		u.waiting = "Version " + u.staged.Version + " installs when " + why + "."
		if asked && state.win == nil {
			tell(u.waiting)
		}
		pushWindow(state)
		return
	}
	u.pressed, u.waiting, u.said = false, "", ""
	staged := u.staged
	u.staged, u.installing = nil, true
	comeBack(state, state.win.OnScreen())
	pushWindow(state)
	go func() {
		defer safe.Catch(appLog, "install update", afterFault(state, func(err error) {
			u.installing = false
			say(state, err.Error())
		}))
		_, err := ask(wire.Request{Op: wire.OpInstall, Package: &wire.Package{
			Path: staged.Path, Version: staged.Version, Signature: staged.Signature}})
		post(state, func() {
			if err != nil {
				u.installing = false
				comeBack(state, false)
				_ = os.Remove(staged.Path)
				appLog("[error] updates: version %s was not installed: %v", staged.Version, err)
				say(state, err.Error())
				return
			}
			showBalloon(state, "Installing the update", "Version "+staged.Version+". The VPN is away for some seconds, and nothing goes past it.")
			go func() { // long enough to be read
				time.Sleep(2 * time.Second)
				post(state, func() { postQuit.Call(0) })
			}()
		})
	}()
}

// comeBack remembers whether the window is open, so that the updated app opens it again.
func comeBack(state *appState, open bool) {
	if state.settings.OpenAfterUpdate == open {
		return
	}
	state.settings.OpenAfterUpdate = open
	if err := core.SaveSettings(state.settings); err != nil {
		appLog("updates: whether the window was open could not be saved: %v", err)
	}
}

// untouched is how long ago the keyboard or mouse of this PC was last used.
func untouched() time.Duration {
	in := struct{ size, tick uint32 }{size: 8}
	if call(user32, "GetLastInputInfo", uintptr(unsafe.Pointer(&in))) == 0 {
		return 0 // not known: as if in use
	}
	return time.Duration(uint32(call(kernel32, "GetTickCount"))-in.tick) * time.Millisecond
}

func updateMenu(state *appState, menu uintptr) {
	if why := state.upd.with.Off(); why != "" {
		appendMenuItem(menu, MF_STRING|MF_DISABLED|MF_GRAYED, 0, "No self-update: "+why)
		return
	}
	appendMenuItem(menu, MF_STRING, 9020, "Check for updates")
	label := "Install updates by itself"
	if !state.settings.NoAutoUpdate {
		label = "✓ " + label
	}
	appendMenuItem(menu, MF_STRING, 9021, label)
}

// tellServer asks the server for another exit node. This PC speaks for itself; a server from before that
// was possible takes the token.
func tellServer(ctx context.Context, settings core.Settings, token, exit string) (newConfig bool, address string, err error) {
	device, err := deviceClient(ctx, settings)
	if err != nil {
		return false, "", err
	}
	defer device.CloseIdleConnections()
	newConfig, address, err = device.SetExit(ctx, exit)
	if err == nil || token == "" || !core.OldServer(err) {
		return newConfig, address, err
	}
	old, err := core.New(settings, token)
	if err != nil {
		return false, "", err
	}
	defer old.CloseIdleConnections()
	return old.SetExit(ctx, exit)
}

// deviceClient is this PC asking for itself. The saved address can mean a port that is not there inside the VPN, and with
// only a file there is none. Then it is the usual port at the server's own address, with the certificate that is known. When none
// is, with whatever it has: WireGuard proves that this is the server, and nothing secret is sent.
func deviceClient(ctx context.Context, settings core.Settings) (*core.Client, error) {
	saved, err := core.NewDevice(settings, vpnHost)
	if err == nil {
		if err = saved.Reach(ctx); err == nil {
			return saved, nil
		}
		saved.CloseIdleConnections()
	}
	at := "https://" + net.JoinHostPort(vpnHost(ctx), "8090")
	pin := cmp.Or(settings.PinSHA256, probe.OwnCertificate(ctx, at))
	if pin == "" {
		return nil, errors.New("Your server's page does not answer inside the VPN, so nothing goes out yet. " +
			"If you use no exit node, or this is not an " + brand.This.Name + " server, press \"Go out through your server\".")
	}
	return core.NewDevice(core.Settings{Address: at, PinSHA256: pin}, vpnHost)
}

// exitWorkOf is that work on this PC, with the service and the server.
func exitWorkOf(state *appState, settings core.Settings) exitWork {
	return exitWork{ask: ask,
		server: func(ctx context.Context) (exitServer, error) { return deviceClient(ctx, settings) },
		held: func(st *wire.Status) {
			post(state, func() {
				state.vpn.status = st
				pushWindow(state)
			})
		}}
}

// tendExit finds out where the internet goes while that is not known, connects again to an exit node that stopped
// answering, and takes over one the server still carries.
func tendExit(state *appState) {
	exit, vpn := exitToMake(state.status, state.update.Link == core.Live, state.vpn.status), state.vpn.status
	first, most := 30*time.Second, 5*time.Minute
	if exit == "" {
		if first, most = 5*time.Second, time.Minute; vpn == nil || !vpn.Waiting || !serverThere(vpn) {
			state.exitWait = 0
			if vpn != nil && !vpn.OnHold() {
				state.exitNext, state.exitSaid = time.Time{}, ""
			}
			return
		}
	}
	if state.exitBusy || state.vpn.changing.Load() || time.Now().Before(state.exitNext) {
		return
	}
	state.exitWait = min(max(2*state.exitWait, first), most)
	state.exitNext = time.Now().Add(state.exitWait)
	changeExit(state, exit, true)
}

// setExit sends one change. The tick moves only when it is confirmed.
func setExit(state *appState, exit string) { changeExit(state, exit, false) }

// changeExit is setExit; quiet is for one nobody just asked for: without an exit node it is still to be found out.
func changeExit(state *appState, exit string, quiet bool) {
	if state.exitBusy {
		if !quiet { // it does not wait for one that nobody is waiting for any more
			state.exitThen = func() { changeExit(state, exit, false) }
			state.exitStop()
		}
		return
	}
	state.exitThen = nil
	failed := func(err error) {
		state.exitSaid = sentence(err.Error())
		state.logf("[error] exit: not changed: %v", err)
		if !quiet {
			showBalloon(state, "Exit node not changed", state.exitSaid)
		}
	}
	vpn := state.vpn.status
	ours := vpn != nil && vpn.Phase == "active"
	alone := ours && vpn.Waiting && exit == "" // the service can be told without a server that knows this app
	token, err := state.vault.Load(state.settings.Address)
	if !alone && !quiet && (err != nil || state.settings.Address == "") {
		failed(errors.New("Paste the link from your server first"))
		return
	}
	find := quiet && exit == ""
	direct := ours && exit != "" && (quiet || state.status != nil && slices.Contains(state.status.Me.Direct, exit))
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	state.exitBusy, state.exitStop = true, cancel
	gen, settings := state.gen, state.settings
	go func() {
		defer safe.Catch(appLog, "set exit node", afterFault(state, func(err error) {
			state.exitBusy = false
			failed(err)
		}))
		defer cancel()
		var newConfig bool
		var address string
		var now *wire.Status
		var err error
		switch {
		case find:
			exit, now, err = exitWorkOf(state, settings).find(ctx)
			direct = exit != ""
		case direct:
			now, err = exitWorkOf(state, settings).connect(ctx, exit)
		default:
			if newConfig, address, err = tellServer(ctx, settings, token, exit); err != nil && alone {
				appLog("exit: the server was not told: %v", err) // it may be none of ours, and the person chose it
				err = nil
			}
			if err == nil && ours && (vpn.Exit != "" || vpn.Waiting) {
				var out wire.Response
				out, err = ask(wire.Request{Op: wire.OpExit})
				now = out.Status
			}
		}
		post(state, func() {
			state.exitBusy = false
			defer pushWindow(state)
			if address != "" {
				if state.vpn.exits == nil {
					state.vpn.exits = map[string]string{}
				}
				state.vpn.exits[exit] = address
			}
			if now != nil {
				state.vpn.status = now
			}
			if then := state.exitThen; then != nil {
				state.exitThen = nil
				then()
				return
			}
			if gen != state.gen {
				return // another server or token by now
			}
			if err != nil {
				failed(err)
				return
			}
			state.exitSaid = ""
			chosen := cmp.Or(exit, "the server")
			if direct {
				chosen += ", straight from this PC"
			}
			state.logf("[info] exit: %s", chosen)
			if state.status != nil {
				st := *state.status
				if st.Me.Exit = exit; direct {
					st.Me.Exit = ""
				}
				state.status = &st
			}
			if ours {
				state.vpn.declined = ""
				if p := state.vpn.status.Protection; exit == "" && p != nil && p.Partial {
					if !state.vpnPageInFront() && !quiet {
						showBalloon(state, "Exit node", "No exit node. The internet of this PC does not go through the VPN.")
					}
					return
				}
				if !quiet {
					state.vpn.news, state.vpn.newsTill = ExitNews(exit, address), time.Now().Add(3*time.Minute)
				}
				if !newConfig { // otherwise it is told when the new settings work
					exitReady(state)
				}
				syncVPN(state) // the VPN is ours: the new settings come by themselves
				return
			}
			if !newConfig || exit == "" {
				if state.vpnPageInFront() {
					return // the page shows the exit node
				}
				showBalloon(state, "Exit node", ExitNews(exit, address))
				return
			}
			if askBox(ExitNewConfig, "The exit node does nothing yet", "Open the web page", "Later", false) {
				openServer(state)
			}
		})
	}()
}
