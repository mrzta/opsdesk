//go:build !windows

package agent

import "errors"

var errNotWindows = errors.New("This only works on Windows.")

type noSystem struct{}

// NewSystem is a stand-in: the app runs on Windows only.
func NewSystem() System { return noSystem{} }

// IsElevated is always false here.
func IsElevated() bool { return false }

func (noSystem) Hello() map[string]any                   { return map[string]any{} }
func (noSystem) Metrics() map[string]any                 { return nil }
func (noSystem) Drives() []string                        { return nil }
func (noSystem) OpenTerminal(int, int) (Terminal, error) { return nil, errNotWindows }
func (noSystem) Power(bool, int) error                   { return errNotWindows }
func (noSystem) CancelPower() error                      { return errNotWindows }
func (noSystem) Lock() error                             { return errNotWindows }
func (noSystem) Recycle(string) error                    { return errNotWindows }
func (noSystem) IsLink(string) bool                      { return false }
func (noSystem) Local(p string) string                   { return p }
