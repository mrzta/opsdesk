package setup

import (
	"errors"

	"golang.org/x/sys/windows/registry"
)

// WindowsRegistry is the real HKCU registry adapter.
type WindowsRegistry struct{}

func (WindowsRegistry) RunValue() (string, bool) {
	k, err := registry.OpenKey(registry.CURRENT_USER, RunKey, registry.QUERY_VALUE)
	if err != nil {
		return "", false
	}
	defer k.Close()
	v, _, err := k.GetStringValue(RunValue)
	return v, err == nil
}

func (WindowsRegistry) SetRunValue(value string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, RunKey, registry.SET_VALUE)
	if err != nil {
		return errors.New("the registry key could not be opened")
	}
	defer k.Close()
	if value != "" {
		return k.SetStringValue(RunValue, value)
	}
	if err := k.DeleteValue(RunValue); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return errors.New("the registry value could not be removed")
	}
	return nil
}

func (WindowsRegistry) HasUninstall() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, UninstallKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	k.Close()
	return true
}

func (WindowsRegistry) DeleteUninstall() error {
	if err := registry.DeleteKey(registry.CURRENT_USER, UninstallKey); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return errors.New("the uninstall registry key could not be removed")
	}
	return nil
}
