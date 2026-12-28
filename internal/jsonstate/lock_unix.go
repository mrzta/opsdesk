//go:build unix

package jsonstate

import (
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// SharedLock serializes access to a state file across goroutines and processes
// using flock(2), matching opsdesk/jsonstate.py:SharedLock.
type SharedLock struct {
	Path string
	mu   sync.Mutex
}

// With acquires the in-process mutex and cross-process exclusive flock, runs fn,
// and releases both.
func (l *SharedLock) With(fn func() error) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(l.Path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(l.Path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()

	return fn()
}
