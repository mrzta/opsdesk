//go:build !windows

package winupd

import (
	"context"
	"errors"
)

var errNotWindows = errors.New("Windows Update is only available on Windows.")

// Read is a stand-in: the reader runs on Windows only.
func Read(context.Context, bool, ...logFunc) (Record, error) { return Record{}, errNotWindows }

// NewWindowsBackend is a stand-in: the installer runs on Windows only.
func NewWindowsBackend(...logFunc) Backend { return nil }
