// Package toast holds the app icon embedded in the VPN program; Windows needs it as a file.
package toast

import (
	"bytes"
	_ "embed"
	"os"
	"path/filepath"
)

//go:embed app.ico
var ICO []byte

// WriteIcon saves the embedded icon at path when the file is missing or differs.
func WriteIcon(path string) error {
	if path == "" {
		return os.ErrInvalid
	}
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, ICO) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, ICO, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
