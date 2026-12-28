// Package store keeps the small settings file (address and window place), written atomically
// with no access for other users, and the pure rules that keep the window on screen.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const maxSettings = 64 * 1024

// Place is the window's normal rectangle in physical pixels plus its maximised state.
type Place struct {
	X         int32 `json:"x"`
	Y         int32 `json:"y"`
	W         int32 `json:"w"`
	H         int32 `json:"h"`
	Maximized bool  `json:"maximized,omitempty"`
}

// Settings is everything kept between starts.
type Settings struct {
	Address        string `json:"address,omitempty"`
	PinSHA256      string `json:"pin_sha256,omitempty"` // of the certificate the person accepted for Address
	Window         Place  `json:"window"`
	BackgroundHint bool   `json:"background_hint,omitempty"`
	SignedIn       bool   `json:"signed_in,omitempty"` // someone has signed in on this PC before
}

// Load reads settings; a missing file is an empty, valid start.
func Load(path string) (Settings, error) {
	var s Settings
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, fmt.Errorf("settings could not be read: %w", err)
	}
	if len(data) > maxSettings {
		return s, errors.New("settings are too large")
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return Settings{}, errors.New("settings are not valid JSON")
	}
	return s, nil
}

// SetAside moves a settings file that could not be read out of the way, to <path>.damaged
// beside it (replacing an older one), so it can be looked at and is not silently overwritten.
// It returns the new path.
func SetAside(path string) (string, error) {
	aside := path + ".damaged"
	if err := os.Rename(path, aside); err != nil {
		return "", err
	}
	return aside, nil
}

// Save writes settings atomically, readable only by this user.
func Save(path string, s Settings) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return errors.New("settings folder could not be created")
		}
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return errors.New("settings could not be encoded")
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".settings-*.tmp")
	if err != nil {
		return errors.New("settings could not be written")
	}
	name := tmp.Name()
	// Cleanup after a failed write: the write error is what is returned, and a temporary
	// file that could not be removed is harmless (it never replaces the real one).
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return errors.New("settings could not be protected")
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return errors.New("settings could not be written")
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return errors.New("settings could not be written")
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name) // as in cleanup: the returned error is what counts
		return errors.New("settings could not be written")
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name) // the old file is untouched; only the temporary copy goes
		return errors.New("settings could not be saved")
	}
	return nil
}
