package setup

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type realFS struct {
	OSFS
	links map[string]bool
}

func (f realFS) IsLink(name string) bool { return f.links[name] }

type fakePC struct {
	run, entry, stopped, shortcut bool
}

func (p *fakePC) RunValue() (string, bool)       { return "x", p.run }
func (p *fakePC) SetRunValue(v string) error     { p.run = v != ""; return nil }
func (p *fakePC) HasUninstall() bool             { return p.entry }
func (p *fakePC) DeleteUninstall() error         { p.entry = false; return nil }
func (p *fakePC) Remove() error                  { p.shortcut = false; return nil }
func (p *fakePC) RequestQuit() error             { return nil }
func (p *fakePC) WaitStopped(time.Duration) bool { return p.stopped }

// The old per-user copy goes, its own files only; a copy that will not quit or a folder that is
// a link leaves everything as it was.
func TestRemoveOldCopy(t *testing.T) {
	for _, c := range []struct {
		name                                 string
		run, stopped, link, foreign, nothing bool
	}{
		{name: "with startup", run: true, stopped: true},
		{name: "startup off, another file", stopped: true, foreign: true},
		{name: "will not quit"},
		{name: "a link", stopped: true, link: true},
		{name: "nothing there", stopped: true, nothing: true},
	} {
		dir := filepath.Join(t.TempDir(), "old")
		os.MkdirAll(dir, 0o700)
		exe := filepath.Join(dir, ExeName)
		if !c.nothing {
			os.WriteFile(exe, []byte("x"), 0o600)
			os.WriteFile(exe+".old", []byte("x"), 0o600)
		}
		if c.foreign {
			os.WriteFile(filepath.Join(dir, "mine.txt"), []byte("x"), 0o600)
		}
		pc := &fakePC{run: c.run, entry: !c.nothing, stopped: c.stopped, shortcut: true}
		m := &Manager{FS: realFS{links: map[string]bool{dir: c.link}}, Registry: pc, Shortcuts: pc, Processes: pc, Dir: dir}
		got, err := m.RemoveOldCopy()
		kept := !c.stopped || c.link
		if (err != nil) != kept || got.Found != (!kept && !c.nothing) || got.StartupOff != (got.Found && !c.run) {
			t.Errorf("%s: %+v %v", c.name, got, err)
		}
		_, exeErr := os.Stat(exe)
		_, dirErr := os.Stat(dir)
		if kept && (exeErr != nil || !pc.entry || !pc.shortcut) {
			t.Errorf("%s: something was removed", c.name)
		}
		if got.Found && (!errors.Is(exeErr, os.ErrNotExist) || pc.entry || pc.run || pc.shortcut || (dirErr == nil) != c.foreign) {
			t.Errorf("%s: something was left", c.name)
		}
	}
}
