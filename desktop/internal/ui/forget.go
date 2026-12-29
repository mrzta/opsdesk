package ui

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

// forgetPages removes what older versions kept in dir: before 4.5 the admin's pages inside the app, before 4.6 the window's browser.
func forgetPages(dir string) error {
	problems := []error{removeDir(filepath.Join(dir, "browser"), 10, 200*time.Millisecond), removeDir(filepath.Join(dir, "window", "EBWebView"), 10, 200*time.Millisecond)}
	_ = os.Remove(filepath.Join(dir, "window")) // when nothing else is in it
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
