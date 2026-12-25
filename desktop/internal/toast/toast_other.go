//go:build !windows

package toast

import "errors"

var errNotWindows = errors.New("notifications: only on Windows")

// Register does nothing here.
func Register(App) error { return errNotWindows }

// Unregister does nothing here.
func Unregister(App) error { return errNotWindows }

// Show does nothing here.
func Show(App, Note) error { return errNotWindows }

// Remove does nothing here.
func Remove(app App, group, id string) error { return errNotWindows }

// Allowed is always no here.
func Allowed(App) (bool, string) { return false, errNotWindows.Error() }
