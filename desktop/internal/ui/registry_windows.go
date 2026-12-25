//go:build windows

package ui

import (
	"errors"
	"os"

	"golang.org/x/sys/windows/registry"

	"wintray/internal/core"
	"wintray/internal/setup"
)

// Start with Windows has two places. The installer's entry is the whole PC's and needs
// administrator rights to change, so the person's "off" is a setting and their "on", where the
// installer made none, an entry of their own.

func machineStartup() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, setup.RunKey, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return false
	}
	defer k.Close()
	_, _, err = k.GetStringValue(setup.RunValue)
	return err == nil
}

func startupEnabled(settings core.Settings) bool {
	_, own := (setup.WindowsRegistry{}).RunValue()
	return own || machineStartup() && !settings.NoStartup
}

func setStartup(state *appState, on bool) error {
	value := ""
	if on && !machineStartup() {
		exe, err := os.Executable()
		if err != nil {
			return errors.New("Could not find this program's path for Start with Windows.")
		}
		value = setup.RunValueFor(exe)
	}
	if err := (setup.WindowsRegistry{}).SetRunValue(value); err != nil {
		return errors.New("Could not change the Start with Windows setting.")
	}
	settings := state.settings
	settings.NoStartup = !on
	if err := core.SaveSettings(settings); err != nil {
		return err
	}
	state.settings = settings
	return nil
}
