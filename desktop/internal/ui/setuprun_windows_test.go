package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wintray/internal/core"
	"wintray/internal/vpn/wire"
)

type memoryVault map[string]string

func (v memoryVault) Load(at string) (string, error) { return v[at], nil }
func (v memoryVault) Save(at, secret string) error   { v[at] = secret; return nil }
func (v memoryVault) Delete(at string) error         { delete(v, at); return nil }

// The VPN of a new server's link waits in the vault, over a restart of the app, until it is on or another server is set up.
func TestTheLinksVPNWaits(t *testing.T) {
	home := t.TempDir()
	t.Setenv("APPDATA", home)
	t.Setenv("LOCALAPPDATA", home) // the app that is installed here has its settings there
	if !strings.HasPrefix(deskSettingsPath(), home) || !strings.HasPrefix(dataDir(), home) {
		t.Fatal("this would write into the installed app's settings")
	}
	data, err := os.ReadFile("../vpn/wire/testdata/code.txt")
	if err != nil {
		t.Fatal(err)
	}
	code, vault := strings.TrimSpace(string(data)), memoryVault{}
	busy := func() *appState { // another setup window is open: the code must not be lost then either
		s := &appState{vault: vault, setup: &setupRun{win: &setupWindow{}, m: setupModel{Page: pageWorking}}}
		s.later, _ = vault.Load(laterCode)
		return s
	}
	state := busy()
	openCode(state, code, "")
	if again := busy(); vault[laterCode] != code || again.later != code || !windowInput(again).Later {
		t.Fatalf("the VPN of the link is lost: %d in the vault", len(vault))
	}
	_ = filepath.WalkDir(home, func(path string, d os.DirEntry, _ error) error {
		if d.IsDir() {
			return nil
		}
		if text, _ := os.ReadFile(path); strings.Contains(string(text), code) {
			t.Errorf("the key is in %s", path)
		}
		return nil
	})
	if err := saveConnection(state, core.Settings{Address: "https://127.0.0.1:1"}, "token", nil); err != nil {
		t.Fatal(err)
	}
	stopClient(state)
	if _, there := vault[laterCode]; there || state.later != "" {
		t.Error("the key is kept although another server is set up")
	}
	// A PC with a VPN is asked whether it may be replaced: nothing waits.
	state.vpn.status = &wire.Status{Phase: "active"}
	if openCode(state, code, ""); state.later != "" || len(vault) != 1 {
		t.Error("a code waits on a PC that has a VPN")
	}
	keepLater(state, "nonsense")
	if keepLater(state, ""); len(vault) != 1 {
		t.Error("not removed")
	}
}
