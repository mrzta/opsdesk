//go:build !unix

package jsonstate

import (
	"sync"
)

// SharedLock serializes access to a state file within the process on non-Unix
// platforms. On Linux/Unix, lock_unix.go adds cross-process flock(2).
type SharedLock struct {
	Path string
	mu   sync.Mutex
}

// With acquires the in-process mutex and runs fn.
func (l *SharedLock) With(fn func() error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return fn()
}
