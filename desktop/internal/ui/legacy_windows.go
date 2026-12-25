//go:build windows

package ui

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"wintray/brand"
	"wintray/internal/agent"
	"wintray/internal/core"
	"wintray/internal/setup"
	"wintray/internal/toast"
	"wintray/internal/vpn/win"
	"wintray/internal/vpn/wire"
	webwindow "wintray/internal/window"
)

const (
	// wordInstalled starts the app from the installer's last page: it may offer the VPN.
	wordInstalled = "--installed"
	// wordUpdated starts it after an update by itself: it stays quiet.
	wordUpdated = "--updated"
	// wordUninstalling is the installer's step before it removes the app, run as the person.
	wordUninstalling = "--uninstalling"
)

type oldShortcut struct{}

func (oldShortcut) Remove() error {
	base := os.Getenv("APPDATA")
	if base == "" {
		return errors.New("APPDATA is not set")
	}
	return (setup.OSFS{}).Remove(filepath.Join(base, "Microsoft", "Windows", "Start Menu", "Programs", setup.ShortcutName+".lnk"))
}

// removeOldCopy runs before anything else in the installed app: the copy that earlier versions
// put into this user's own folder goes, with its shortcut and entries.
func removeOldCopy(exe string, settings *core.Settings) {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" || !machineStartup() && !win.Installed() {
		return // not the installed app
	}
	dir := setup.InstalledDir(local)
	if filepath.Dir(exe) == dir {
		return
	}
	m := &setup.Manager{FS: setup.OSFS{}, Registry: setup.WindowsRegistry{}, Shortcuts: oldShortcut{},
		Processes: newWindowsProcesses(), Dir: dir}
	got, err := m.RemoveOldCopy()
	if err != nil {
		if log := updateLogger(); log != nil {
			log.Printf("[error] old copy: %v", err)
		}
	}
	if got.Found && got.StartupOff && !settings.NoStartup {
		settings.NoStartup = true
		if err := core.SaveSettings(*settings); err != nil {
			appLog("old copy: the start-up choice was not saved: %v", err)
		}
	}
}

func updateLogger() *agent.Log {
	if dir := dataDir(); dir != "" {
		return &agent.Log{Path: filepath.Join(dir, "update.log")}
	}
	return nil
}

// forgetEverything removes the saved token and settings, and has the service forget the VPN.
func forgetEverything() error {
	var problems []error
	if win.Installed() {
		if _, err := ask(wire.Request{Op: wire.OpForget}); err != nil {
			problems = append(problems, err)
		}
	}
	settings, err := core.LoadSettings()
	if err == nil && settings.Address != "" {
		problems = append(problems, core.NewVault().Delete(settings.Address))
	}
	problems = append(problems, core.RemoveSettings())
	problems = append(problems, removeLogshipState())
	if dir := webwindow.DataDir(); dir != "" {
		// The windows' browser caches, no secrets. An engine may hold a file for a moment.
		parent := filepath.Dir(dir)
		for i := 0; i < 10 && os.RemoveAll(dir) != nil; i++ {
			time.Sleep(200 * time.Millisecond)
		}
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			deskDir := filepath.Join(local, brand.This.Folder)
			_ = removeDir(filepath.Join(deskDir, "browser"), 10, 200*time.Millisecond) // as above
			problems = append(problems, forgetDeskSettings(deskDir))
			for _, name := range []string{"app.log", "app.log.old"} {
				if err := os.Remove(filepath.Join(deskDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
					problems = append(problems, err)
				}
			}
		}
		_ = os.Remove(parent) // only when nothing else is in it
	}
	return errors.Join(problems...)
}

// uninstalling closes the running app and takes away what only this person has. level is the
// installer's UILevel: 2 is silent, and then the saved token and settings stay.
func uninstalling(level string) {
	p := newWindowsProcesses()
	if err := p.RequestQuit(); err != nil {
		appLog("[error] uninstall: the app was not asked to close: %v", err)
	}
	p.WaitStopped(10 * time.Second)
	if err := (setup.WindowsRegistry{}).SetRunValue(""); err != nil {
		appLog("uninstall: the start-up entry was not removed: %v", err)
	}
	// The log sender's remembered place goes too, whichever keeps the sign-in.
	if err := removeLogshipState(); err != nil {
		appLog("uninstall: the log sender's state was not removed: %v", err)
	}
	if exe, err := os.Executable(); err == nil {
		if err := toast.Unregister(notificationApp(exe)); err != nil {
			if log := updateLogger(); log != nil {
				log.Printf("[error] notifications: could not remove registration: %v", err)
			}
		}
	}
	if level == "2" {
		return
	}
	if messageBoxText("Also remove the saved sign-in, settings and VPN profile of this PC?\n\nNo keeps them, so that "+brand.This.Name+" works again after a new installation.",
		"Uninstall "+brand.This.Full, MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING) != IDYES {
		return
	}
	if err := forgetEverything(); err != nil {
		messageBoxText("Not everything could be removed.\n\n"+err.Error(), "Uninstall "+brand.This.Full, MB_OK|MB_ICONWARNING)
	}
}

// handleCommandArgs runs the fixed command-line modes. Nothing from the
// command line is ever used as a path or a command.
func handleCommandArgs() bool {
	args := os.Args[1:]
	if len(args) == 0 {
		return false
	}
	if startedByNote() {
		return false
	}
	switch args[0] {
	case wordUninstalling:
		if len(args) == 2 {
			uninstalling(args[1])
		}
		return true
	case "--show-setup":
		if len(args) == 2 {
			showSetup(args[1]) // one of a few fixed words
		}
		return true
	}
	return false
}

// startedByNote: Windows started the program for a click on one of its notifications.
func startedByNote() bool {
	if len(os.Args) != 2 {
		return false
	}
	_, ok := toast.ParseLaunch(os.Args[1], toastScheme)
	return ok
}

func startedWith(word string) bool {
	for _, a := range os.Args[1:] {
		if a == word {
			return true
		}
	}
	return false
}
