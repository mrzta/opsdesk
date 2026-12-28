package ui

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

// forgetDeskSettings removes the full app's saved server address and signed-in mark.
func forgetDeskSettings(dir string) error {
	var problems []error
	for _, name := range []string{"settings.json", "settings.json.damaged"} {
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
