// Package jsonstate provides atomic JSON state file reads and writes,
// preserving damaged files alongside the original (matching opsdesk/jsonstate.py).
package jsonstate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

// ReadJSON reads JSON from path into dst. If the file does not exist, dst is left
// unchanged and (false, nil) is returned. If the file is corrupt JSON, a copy is
// saved beside it as <path>.damaged-<hash> (mode 0600) so it is never lost.
func ReadJSON(path string, dst any) (exists bool, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if err := json.Unmarshal(data, dst); err != nil {
		copyPath := keepDamaged(path, data, err)
		return true, fmt.Errorf("damaged JSON in %s (backup: %s): %w", path, copyPath, err)
	}
	return true, nil
}

// WriteJSON atomically writes v as JSON to path (mode 0600) using a temp file
// in the same directory, fsync, and rename.
func WriteJSON(path string, v any) error {
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".opsdesk-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func keepDamaged(path string, data []byte, cause error) string {
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])[:12]
	copyPath := fmt.Sprintf("%s.damaged-%s", path, digest)
	if _, err := os.Stat(copyPath); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(copyPath, data, 0o600); err != nil {
			log.Printf("could not keep a copy of damaged %s: %v", path, err)
			return ""
		}
	}
	log.Printf("state file %s is damaged (%v); kept a copy as %s", path, cause, copyPath)
	return copyPath
}
