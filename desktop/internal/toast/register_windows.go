//go:build windows

package toast

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const (
	classes  = `Software\Classes\`
	modelIDs = classes + `AppUserModelId\`
)

// Register gives the app its name and icon on notifications and makes clicks start app.Exe.
// It writes under HKCU only, and only what differs, so it can run at every start.
func Register(app App) error {
	if err := errors.Join(checkID(app), checkScheme(app)); err != nil {
		return err
	}
	if app.Name == "" || !filepath.IsAbs(app.Exe) || strings.ContainsRune(app.Exe, '"') {
		return errors.New("notifications: the app needs a name and the full path of its program")
	}
	scheme := classes + app.Scheme
	values := []struct{ path, name, value string }{
		{modelIDs + app.ID, "DisplayName", app.Name},
		{modelIDs + app.ID, "IconUri", app.IconPath},
		{scheme, "", "URL:" + app.Name},
		{scheme, "URL Protocol", ""},
		{scheme + `\shell\open\command`, "", openCommand(app.Exe)},
	}
	for _, v := range values {
		if err := set(v.path, v.name, v.value, v.name == "IconUri"); err != nil {
			return fmt.Errorf("notifications: could not register the app: %w", err)
		}
	}
	return nil
}

// set writes one string if it is not there already. An optional one that is empty is removed.
func set(path, name, value string, optional bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if optional && value == "" {
		if err := k.DeleteValue(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if old, kind, err := k.GetStringValue(name); err == nil && kind == registry.SZ && old == value {
		return nil
	}
	return k.SetStringValue(name, value)
}

// Unregister removes what Register wrote, and the app's notes from the action centre.
func Unregister(app App) error {
	if err := errors.Join(checkID(app), checkScheme(app)); err != nil {
		return err
	}
	_ = clearAll(app.ID) // there may be none, and the keys must go either way
	scheme := classes + app.Scheme
	var failed []error
	// Children first: a key with subkeys can not be deleted.
	for _, path := range []string{
		scheme + `\shell\open\command`, scheme + `\shell\open`, scheme + `\shell`, scheme, modelIDs + app.ID,
	} {
		if err := registry.DeleteKey(registry.CURRENT_USER, path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			failed = append(failed, fmt.Errorf("notifications: could not remove %s: %w", path, err))
		}
	}
	return errors.Join(failed...)
}
