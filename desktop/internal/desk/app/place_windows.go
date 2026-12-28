//go:build windows

package app

import (
	"encoding/json"
	"runtime"
	"strings"
	"unsafe"

	"wintray/internal/desk/nav"
	"wintray/internal/webview"
)

func onDesktopURL(origin, raw string) bool {
	if origin == "" || !nav.SameOrigin(origin, raw) {
		return false
	}
	path, ok := nav.URLPath(raw)
	return ok && strings.HasPrefix(path, "/desktop/")
}

// GoPlace opens a place from a notification click without reloading the page when possible.
func (c *Controller) GoPlace(place string) {
	if c == nil || c.closed {
		return
	}
	if c.view != 0 && c.onDesktop && !c.onStart {
		if c.setHash(place) {
			c.pendingPlace, c.pendingInURL = place, true
			c.schedulePendingCheck()
			return
		}
	}
	c.pendingPlace, c.pendingInURL = place, false
}

func (c *Controller) setHash(place string) bool {
	if c == nil || c.closed || c.view == 0 {
		return false
	}
	quoted, err := json.Marshal(place)
	if err != nil {
		return false
	}
	script := "window.location.hash = " + string(quoted) + ";"
	p := webview.UTF16(script)
	hr := webview.Vcall(c.view, webview.ViewExecuteScript, uintptr(unsafe.Pointer(p)), 0)
	runtime.KeepAlive(p)
	runtime.KeepAlive(script)
	if webview.HRFailed(hr) {
		c.logf("could not open the place in the page (0x%08X)", uint32(hr))
		return false
	}
	return true
}

func (c *Controller) schedulePendingCheck() {
	if c != nil && !c.closed && c.parent != 0 {
		setTimer.Call(c.parent, timerPendingID, 5000, 0)
	}
}

// PendingTimer is called by the window's message loop when its timer fires.
func (c *Controller) PendingTimer() {
	if c == nil || c.closed {
		return
	}
	if c.pendingPlace == "" {
		if c.parent != 0 {
			killTimer.Call(c.parent, timerPendingID)
		}
		return
	}
	if c.pendingInURL && c.onDesktop {
		c.pendingPlace, c.pendingInURL = "", false
		if c.parent != 0 {
			killTimer.Call(c.parent, timerPendingID)
		}
	}
}
