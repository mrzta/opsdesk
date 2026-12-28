package ui

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"wintray/brand"
	"wintray/internal/logship"
)

// logshipStatePath is the small remembered-place file of the central log sender, beside app.log.
func logshipStatePath() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.Getenv("APPDATA")
	}
	if base == "" {
		return ""
	}
	return filepath.Join(base, brand.This.Folder, "logship.json")
}

func removeLogshipState() error {
	return logship.RemoveState(logshipStatePath())
}

// forgetDeskSettings removes the full app's saved server address, signed-in mark and the
// log sender's remembered place.
func forgetDeskSettings(dir string) error {
	var problems []error
	for _, name := range []string{"settings.json", "settings.json.damaged", "logship.json"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			problems = append(problems, err)
		}
	}
	return errors.Join(problems...)
}

// removeDir removes a folder that a browser engine may hold for a moment after it closed.
func removeDir(dir string, tries int, wait time.Duration) error {
	err := os.RemoveAll(dir)
	for i := 1; i < tries && err != nil; i++ {
		time.Sleep(wait)
		err = os.RemoveAll(dir)
	}
	return err
}
