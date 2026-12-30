// Package jsonstate reads and writes the small JSON files in the state folder. They are always whole, and only the
// web interface's user can read them.
package jsonstate

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
)

// ReadJSON fills dst, and is whether the file is there. A damaged one is kept beside it, because the next change
// writes the file again.
func ReadJSON(path string, dst any) (exists bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(data, dst); err != nil {
		kept := fmt.Sprintf("%s.damaged-%.6x", path, sha256.Sum256(data))
		log.Printf("state file %s is damaged (%v); a copy is kept as %s", path, err, kept)
		return true, errors.Join(fmt.Errorf("%s is damaged: %w", path, err), os.WriteFile(kept, data, 0o600))
	}
	return true, nil
}

// WriteJSON replaces the file in one step.
func WriteJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return Write(path, append(data, '\n'))
}

// Write puts a file there in one piece, readable by its owner only. When that fails, what was there stays.
func Write(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".opsdesk-*.tmp") // readable by its owner only
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // nothing is there any more when all went well
	_, err = tmp.Write(data)
	if err := errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// SharedLock lets one at a time change a file: of this program, and of the command line beside it.
type SharedLock struct {
	Path string
	mu   sync.Mutex
}

// With runs fn alone.
func (l *SharedLock) With(fn func() error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.Path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := flock(f); err != nil {
		return err
	}
	return fn()
}
