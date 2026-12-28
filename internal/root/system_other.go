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

func chownLike(string, fs.FileInfo) error { return nil }

func openPlain(path string) (*os.File, error) { return os.Open(path) }

func ownedByUs(fs.FileInfo) bool { return true }

func rootOnly(fs.FileInfo) bool { return true }

func stop(int) {}

func collect(string) {}

func peerUID(*net.UnixConn) (int, error) { return -1, errors.ErrUnsupported }
