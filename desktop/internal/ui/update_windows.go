//go:build windows

package ui

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"time"
	"unsafe"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/safe"
	"wintray/internal/update"
	"wintray/internal/vpn/win"
	"wintray/internal/vpn/wire"
)

// updates belongs to the UI thread.
type updates struct {
	with            update.Updater
	looked          bool
	at              time.Time // last look, wall clock
	busy            bool      // downloading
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

// runUpdates looks every minute whether the daily check is due or a downloaded version can be
// installed.
func runUpdates(state *appState) {
	state.upd.with, state.upd.began = update.New(core.Version), time.Now()
	update.Clean(downloadDir())
	go safe.Loop(appLog, "update timer", nil, func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for range t.C {
			post(state, func() {
				if state.upd.looked && time.Now().Round(0).Sub(state.upd.at) >= 24*time.Hour {
					state.upd.handled = ""
					checkUpdates(state, false)
				}
				installStaged(state, false)
			})
		}
	})
}

// say shows the answer to a check by hand: in the window, or in a box when there is only the menu.
func say(state *appState, text string) {
	state.upd.said = text
	if state.win == nil || state.win.ctrl == nil {
		tell(text)
	}
	pushWindow(state)
}

func tell(text string) {
	messageBoxText(text, brand.This.Name+" updates", MB_OK)
}

// noteUpdateFound records each newer version once, without logging every daily check.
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
		showBalloon(state, "Update not installed", st.UpdateError, "")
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
	if modal.Load() > 0 || state.setup != nil || state.exitBusy || state.vpn.changing.Load() || !state.manage.agent.Hold() {
		return // looked at again in a few seconds
	}
	comeBack(state, state.win.onScreen())
	cmd := exec.Command(state.exe, wordUpdated)
	cmd.Dir = filepath.Dir(state.exe)
	if err := cmd.Start(); err != nil {
		state.manage.agent.Release()
		u.behind = true
		appLog("updates: the new version could not be started: %v", err)
		say(state, "Version "+st.Version+" is installed. Close this app and open it again.")
		return
	}
	_ = cmd.Process.Release()
	postQuit.Call(0)
}

// lookForUpdate is the button: the server looks for the newest version now.
func lookForUpdate(state *appState) {
	u := &state.upd
	if u.with.Off() != "" || u.checking || u.busy || u.staged != nil || u.installing {
		return
	}
	token, err := state.vault.Load(state.settings.Address)
	if err != nil || token == "" {
		say(state, "Connect this app to "+brand.This.Name+" first.")
		return
	}
	client, err := core.New(state.settings, token)
	if err != nil {
		say(state, err.Error())
		return
	}
	u.checking, u.said = true, ""
	pushWindow(state)
	gen := state.gen
	go func() {
		defer safe.Catch(appLog, "look for update", afterFault(state, func(err error) {
			u.checking = false
			say(state, err.Error())
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		st, err := client.Newest(ctx)
		post(state, func() {
			u.checking = false
			if gen != state.gen {
				pushWindow(state)
				return // another server or token by now
			}
			if err == nil && st != nil && st.Tray != nil && state.status != nil {
				now := *state.status
				now.Tray = st.Tray
				state.status = &now
				if u.with.Newer(st.Tray.Version) {
					noteUpdateFound(state, st.Tray.Version)
				}
			}
			say(state, UpdateAnswer(st, err, core.Version, u.with.Newer))
		})
	}()
}

// checkUpdates looks at what the server says is the newest release. asked is the menu item:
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
	if state.status == nil || state.update.Link != core.Live {
		if asked {
			say(state, "Not connected to "+brand.This.Name+", so it cannot say what the newest version is.")
		}
		return
	}
	u.looked, u.at = true, time.Now().Round(0)
	rel := state.status.Tray
	if rel != nil && u.with.Newer(rel.Version) {
		noteUpdateFound(state, rel.Version)
	}
	switch {
	case rel == nil:
		u.looked = false // not known yet: look again with the next status
		if asked {
			say(state, brand.This.Name+" does not know the newest version yet.")
		}
		return
	case !u.with.Newer(rel.Version):
		if asked {
			say(state, UpdateAnswer(state.status, nil, core.Version, u.with.Newer))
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
	version := rel.Version
	if asked {
		if (state.win == nil || state.win.ctrl == nil) && messageBoxText("Version "+version+" is available. Install it now?", brand.This.Name+" updates", MB_YESNO) != IDYES {
			return
		}
		if u.busy || u.staged != nil {
			return // the daily check started it while the question was open
		}
	} else if u.handled == version {
		return
	} else if state.settings.NoAutoUpdate || state.settings.FailedUpdate == version {
		u.handled = version
		if !state.fullAppInFront() { // its version row already offers it
			showBalloon(state, "Update available", "Version "+version+": open "+brand.This.Name+" and press Update at the bottom left.", "")
		}
		return
	}
	u.handled, u.busy, u.said = version, true, ""
	u.pressed, u.waiting = u.pressed || asked, ""
	pushWindow(state)
	src, with := update.Source{Version: version, URL: rel.URL}, u.with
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
				} else {
					showBalloon(state, "Update not installed", err.Error(), "")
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
	u.pressed = u.pressed || asked
	if InUse(u.pressed, state.win.onScreen(), untouched()) {
		return // looked at again in a minute
	}
	st := state.vpn.status
	why := InstallWait(modal.Load() > 0, state.exitBusy, state.vpn.changing.Load(), state.deskBusy,
		st != nil && st.Updates != nil && st.Updates.Finished == 0)
	if why == "" && !state.manage.agent.Hold() {
		why = "the job or terminal from " + brand.This.Name + " has finished"
	}
	if why != "" { // tried again in a minute
		if !u.pressed {
			return
		}
		u.waiting = "Version " + u.staged.Version + " installs when " + why + "."
		if asked && (state.win == nil || (state.win.ctrl == nil && state.win.desk == nil)) {
			tell(u.waiting)
		}
		pushWindow(state)
		return
	}
	u.pressed, u.waiting, u.said = false, "", ""
	staged := u.staged
	u.staged, u.installing = nil, true
	comeBack(state, state.win.onScreen())
	pushWindow(state)
	go func() {
		// Without this a fault would keep every job waiting for the update for ever.
		defer safe.Catch(appLog, "install update", afterFault(state, func(err error) {
			u.installing = false
			state.manage.agent.Release()
			say(state, err.Error())
		}))
		_, err := ask(wire.Request{Op: wire.OpInstall, Package: &wire.Package{
			Path: staged.Path, Version: staged.Version, Signature: staged.Signature}})
		post(state, func() {
			if err != nil {
				u.installing = false
				comeBack(state, false)
				state.manage.agent.Release()
				_ = os.Remove(staged.Path)
				appLog("[error] updates: version %s was not installed: %v", staged.Version, err)
				say(state, err.Error())
				return
			}
			showBalloon(state, "Installing the update", "Version "+staged.Version+". The VPN and its protection pause for a few seconds.", "")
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

// setExit sends one change. The tick moves only when the server confirms it.
func setExit(state *appState, exit string) {
	if state.exitBusy {
		return
	}
	token, err := state.vault.Load(state.settings.Address)
	if err != nil || token == "" {
		state.logf("[warn] exit: not changed: no saved sign-in")
		showBalloon(state, "Exit node not changed", "Connect this app to "+brand.This.Name+" first.", "")
		return
	}
	client, err := core.New(state.settings, token)
	if err != nil {
		state.logf("[error] exit: not changed: %v", err)
		showBalloon(state, "Exit node not changed", sentence(err.Error()), "")
		return
	}
	state.exitBusy = true
	gen := state.gen
	go func() {
		defer safe.Catch(appLog, "set exit node", afterFault(state, func(err error) {
			state.exitBusy = false
			showBalloon(state, "Exit node not changed", err.Error(), "")
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		newConfig, address, err := client.SetExit(ctx, exit)
		post(state, func() {
			state.exitBusy = false
			if gen != state.gen {
				return // another server or token by now
			}
			if err != nil {
				state.logf("[error] exit: not changed: %v", err)
				showBalloon(state, "Exit node not changed", sentence(err.Error()), "")
				return
			}
			chosen := exit
			if chosen == "" {
				chosen = "none"
			}
			state.logf("[info] exit: changed to %s", chosen)
			if state.status != nil {
				st := *state.status
				st.Me.Exit = exit
				state.status = &st
			}
			if state.vpn.status != nil && state.vpn.status.Phase == "active" {
				state.vpn.declined = ""
				if p := state.vpn.status.Protection; exit == "" && p != nil && p.Partial {
					if !state.vpnPageInFront() {
						showBalloon(state, "Exit node", "No exit node. The internet of this PC does not go through the VPN.", "")
					}
					return
				}
				state.vpn.news, state.vpn.newsTill = ExitNews(exit, address), time.Now().Add(3*time.Minute)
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
				showBalloon(state, "Exit node", ExitNews(exit, address), "")
				return
			}
			if messageBoxText(ExitNewConfig, brand.This.Name, MB_YESNO|MB_ICONWARNING) == IDYES {
				if path := ThisPC(state.status); path != "" {
					openPage(state, path)
				}
			}
		})
	}()
}
