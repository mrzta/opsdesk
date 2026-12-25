//go:build !windows

package winupd

// RunServiceWorker is a stand-in: the service worker runs on Windows only.
func RunServiceWorker() error { return errNotWindows }

// RunReadWorker is a stand-in: the tray reader runs on Windows only.
func RunReadWorker() error { return errNotWindows }
