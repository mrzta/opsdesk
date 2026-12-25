// Package agent lets the server manage this PC: it follows the agent stream and runs the few
// known jobs. It connects out only; it listens on nothing. Operating system calls are behind
// System, so the rules here are tested on any platform.
package agent

import "io"

// System is what the agent needs from the operating system.
type System interface {
	Hello() map[string]any
	Metrics() map[string]any
	// Drives lists the fixed and removable drive letters, such as "C:"; never network drives.
	Drives() []string
	OpenTerminal(cols, rows int) (Terminal, error)
	// Power starts a restart or shutdown after delay seconds, with a Windows notice.
	Power(restart bool, delay int) error
	CancelPower() error
	Lock() error
	// Recycle moves a file or folder to the Recycle Bin.
	Recycle(path string) error
	// IsLink reports a symbolic link or junction.
	IsLink(path string) bool
	// Local turns a checked Windows path into the one to open.
	Local(path string) string
}

// Terminal is one running shell. Read returns an error after the shell and everything it
// started are gone. Close kills that whole process tree and may be called more than once.
type Terminal interface {
	io.ReadWriter
	Resize(cols, rows int) error
	Wait() int // blocks until the shell ends; returns its exit code
	Close() error
}
