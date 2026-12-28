//go:build !linux

package root

import (
	"errors"
	"io/fs"
	"net"
	"os"
)

// The helper only runs on Linux. This is enough for its tests to run on the computer it is written on.

func lock(string, bool) (func(), error) { return func() {}, nil }

func sameOwner(path string, st fs.FileInfo) error { return os.Chmod(path, st.Mode()) }

func ownedByUs(fs.FileInfo) bool { return true }

func rootOnly(fs.FileInfo) bool { return true }

func stop(int) {}

func peerUID(*net.UnixConn) (int, error) { return -1, errors.ErrUnsupported }
