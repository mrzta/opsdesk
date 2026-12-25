// Package setup removes the copy that versions before the installer put into the user's own
// folder, and holds the words of the Start with Windows entry. The saved token, the settings
// and the VPN profile are not touched. The Windows calls sit behind small interfaces so the
// steps can be tested with fakes.
package setup

import (
	"errors"
	"path/filepath"
	"strings"
	"time"

	"wintray/brand"
)

const RunKey = `Software\Microsoft\Windows\CurrentVersion\Run`

var (
	ExeName      = brand.This.Exe
	ShortcutName = brand.This.Shortcut

	UninstallKey = `Software\Microsoft\Windows\CurrentVersion\Uninstall\` + brand.This.Registry
	RunValue     = brand.This.RunValue

	tempPrefix = "." + strings.TrimSuffix(ExeName, ".exe") + "-"
)

// ErrWontQuit means a running copy was asked to quit and did not within the wait.
var ErrWontQuit = errors.New(brand.This.Name + " is still running")

// InstalledDir is where the old copy was.
func InstalledDir(localAppData string) string {
	return filepath.Join(localAppData, "Programs", brand.This.Folder)
}

// QuoteExe quotes a path for a registry command line.
func QuoteExe(path string) string { return `"` + path + `"` }

// RunValueFor is the Start with Windows command line: quiet in the tray at sign-in.
func RunValueFor(exe string) string { return QuoteExe(exe) + " --startup" }

// FS is the small part of the file system the cleanup uses.
type FS interface {
	Remove(name string) error
	RemoveDir(name string) error
	Exists(name string) bool
	IsLink(name string) bool // symbolic link or Windows junction/reparse point
	ReadDirNames(name string) ([]string, error)
}

// Registry is the user's HKCU part.
type Registry interface {
	RunValue() (string, bool)
	SetRunValue(value string) error // "" removes the value
	HasUninstall() bool
	DeleteUninstall() error
}

// Shortcuts is the old Start menu shortcut of this user.
type Shortcuts interface {
	Remove() error
}

// Processes asks running copies to quit. There is deliberately no Kill.
type Processes interface {
	RequestQuit() error
	WaitStopped(timeout time.Duration) bool
}

// Manager holds the old copy's folder and the small system interfaces.
type Manager struct {
	FS        FS
	Registry  Registry
	Shortcuts Shortcuts
	Processes Processes
	Dir       string // the old copy's folder
}

// Removed says what was found.
type Removed struct {
	Found      bool
	StartupOff bool // the person had switched Start with Windows off
}

// RemoveOldCopy takes the old copy away, if there is one. It is safe to call every start.
func (m *Manager) RemoveOldCopy() (Removed, error) {
	exe := filepath.Join(m.Dir, ExeName)
	entry := m.Registry.HasUninstall()
	if !entry && !m.FS.Exists(exe) {
		return Removed{}, nil
	}
	if m.FS.IsLink(m.Dir) || m.FS.Exists(exe) && m.FS.IsLink(exe) {
		return Removed{}, errors.New("The old copy was not removed: its folder is a link or junction.")
	}
	if err := m.Processes.RequestQuit(); err != nil {
		return Removed{}, err
	}
	if !m.Processes.WaitStopped(10 * time.Second) {
		return Removed{}, ErrWontQuit
	}
	_, startup := m.Registry.RunValue()
	out := Removed{Found: true, StartupOff: entry && !startup}
	problems := []error{m.Shortcuts.Remove(), m.Registry.SetRunValue("")}
	for _, name := range []string{"", ".install-old", ".old", ".bad", ".ok"} {
		problems = append(problems, m.FS.Remove(exe+name))
	}
	if names, err := m.FS.ReadDirNames(m.Dir); err == nil {
		left := 0
		for _, name := range names {
			if strings.HasPrefix(name, tempPrefix) && strings.HasSuffix(strings.ToLower(name), ".exe") {
				problems = append(problems, m.FS.Remove(filepath.Join(m.Dir, name)))
			} else {
				left++
			}
		}
		if left == 0 { // only its own files go; anything else keeps the folder
			problems = append(problems, m.FS.RemoveDir(m.Dir))
		}
	}
	if err := errors.Join(problems...); err != nil {
		return out, err // the uninstall entry stays, so the next start tries again
	}
	return out, m.Registry.DeleteUninstall()
}
