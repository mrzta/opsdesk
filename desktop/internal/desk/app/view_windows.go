//go:build windows

package app

import (
	"fmt"
	"runtime"
	"unsafe"

	"wintray/internal/desk/nav"
	"wintray/internal/desk/start"
	"wintray/internal/webview"
	webwindow "wintray/internal/window"
)

// lockSettings turns off what the page must not have. Any refusal means no window.
func (c *Controller) lockSettings() bool {
	var settings uintptr
	if hr := webview.Vcall(c.view, webview.ViewGetSettings, uintptr(unsafe.Pointer(&settings))); webview.HRFailed(hr) || settings == 0 {
		c.failHR("WebView2 did not give its settings", hr)
		return false
	}
	defer webview.Vcall(settings, webview.SlotRelease)
	put := func(obj uintptr, slot int, on bool) bool {
		v := uintptr(0)
		if on {
			v = 1
		}
		if hr := webview.Vcall(obj, slot, v); webview.HRFailed(hr) {
			c.failHR(fmt.Sprintf("WebView2 refused setting %d", slot), hr)
			return false
		}
		return true
	}
	if !put(settings, webview.PutScript, true) || !put(settings, webview.PutWebMessage, true) || !put(settings, webview.PutZoomControl, true) {
		return false
	}
	for _, slot := range []int{webview.PutScriptDialogs, webview.PutStatusBar, webview.PutDevTools, webview.PutContextMenus, webview.PutHostObjects, webview.PutErrorPage} {
		if !put(settings, slot, false) {
			return false
		}
	}
	for _, more := range []struct {
		iid   string
		slots []int
	}{
		{webview.IIDSettings4, []int{webview.PutPasswordSave, webview.PutAutofill}},
		{webview.IIDSettings5, []int{webview.PutPinchZoom}},
		{webview.IIDSettings6, []int{webview.PutSwipe}},
	} {
		s := webview.QI(settings, more.iid)
		if s == 0 {
			c.fail("Microsoft Edge WebView2 is too old for a locked-down window.")
			return false
		}
		ok := true
		for _, slot := range more.slots {
			ok = ok && put(s, slot, false)
		}
		webview.Vcall(s, webview.SlotRelease)
		if !ok {
			return false
		}
	}
	return true
}

// listen adds the handlers that refuse everything but the page's own files and messages.
func (c *Controller) listen() bool {
	view4 := webview.QI(c.view, webview.IIDWebView4)
	if view4 == 0 {
		c.fail("Microsoft Edge WebView2 is too old to refuse downloads.")
		return false
	}
	defer webview.Vcall(view4, webview.SlotRelease)
	view14 := webview.QI(c.view, webview.IIDWebView14)
	if view14 == 0 {
		c.fail("Microsoft Edge WebView2 is too old to handle certificates safely.")
		return false
	}
	defer webview.Vcall(view14, webview.SlotRelease)
	var token int64
	for _, e := range []struct {
		obj     uintptr
		slot    int
		handler func(a, b uintptr) uintptr
	}{
		{c.view, webview.ViewAddNavigation, c.navigationStarting},
		{c.view, webview.ViewAddNavigationDone, c.navigationCompleted},
		{c.view, webview.ViewAddFrameNav, c.frameNavigationStarting},
		{c.view, webview.ViewAddHistoryChanged, c.historyChanged},
		{c.view, webview.ViewAddPermission, c.permissionRequested},
		{c.view, webview.ViewAddProcessFailed, c.processFailed},
		{c.view, webview.ViewAddMessage, c.messageReceived},
		{c.view, webview.ViewAddNewWindow, c.newWindowRequested},
		{c.view, webview.ViewAddResource, c.resourceRequested},
		{view4, webview.View4AddDownload, c.downloadStarting},
		{view14, webview.View14AddCertError, c.certificateError},
	} {
		h := webview.NewHandler(func(r any) {
			c.fail("The page engine stopped unexpectedly.")
		}, e.handler)
		if hr := webview.Vcall(e.obj, e.slot, uintptr(unsafe.Pointer(h)), uintptr(unsafe.Pointer(&token))); webview.HRFailed(hr) {
			c.failHR(fmt.Sprintf("WebView2 refused event %d", e.slot), hr)
			return false
		}
	}
	if errHr := c.addFilter(nav.StartOrigin + "/*"); webview.HRFailed(errHr) {
		c.failHR("WebView2 refused the start page filter", errHr)
		return false
	}
	return true
}

// watchZoom reads the page zoom and follows later changes. The host places the local VPN
// page over the full app, so it needs the current factor to keep both aligned.
func (c *Controller) watchZoom() {
	if c.closed || c.ctrl == 0 {
		return
	}
	c.notifyZoom()
	h := webview.NewHandler(func(r any) {
		c.logf("the page zoom handler failed")
	}, func(_, _ uintptr) uintptr {
		c.notifyZoom()
		return 0
	})
	var token int64
	if hr := webview.Vcall(c.ctrl, ctrlAddZoomChanged, uintptr(unsafe.Pointer(h)), uintptr(unsafe.Pointer(&token))); webview.HRFailed(hr) {
		c.logf("could not watch the page zoom (0x%08X)", uint32(hr))
	}
}

func (c *Controller) notifyZoom() {
	if c.closed || c.ctrl == 0 {
		return
	}
	var factor float64
	if hr := webview.Vcall(c.ctrl, ctrlGetZoomFactor, uintptr(unsafe.Pointer(&factor))); webview.HRFailed(hr) {
		c.logf("could not read the page zoom (0x%08X)", uint32(hr))
		return
	}
	if factor <= 0 || factor == c.zoom {
		return
	}
	c.zoom = factor
	if c.opts.OnZoom != nil {
		c.opts.OnZoom(factor)
	}
}

func (c *Controller) configure() {
	if !c.lockSettings() || !c.listen() {
		return
	}
	c.Resize(0, 0)
	c.SetVisible(true)
	c.ready = true
	c.watchZoom()
	if c.opts.OnReady != nil {
		c.opts.OnReady()
	}
}

// OpenServer switches to this server origin and opens the app's own /desktop/ page.
// A place remembered from a notification click is carried in the hash.
func (c *Controller) OpenServer(origin, token string) {
	if !c.setOrigin(origin) {
		return
	}
	c.onStart = false
	c.pendingStart = false
	c.crashReloaded = false
	c.onDesktop = false
	c.pendingInURL = false
	if token != "" { // the page that makes the first account; after it the server goes on to the app
		c.navURI = origin + "/setup?token=" + token
		c.navigate(c.navURI)
		return
	}
	target := origin + "/desktop/"
	if c.pendingPlace != "" {
		target += c.pendingPlace
		c.pendingInURL = true
	}
	c.navURI = target
	c.navigate(target)
}

// ShowStart shows the embedded start page with an optional address and reason.
func (c *Controller) ShowStart(address, reason string, trust bool) {
	c.startState = start.StateMessage(address, reason, trust)
	if c.onStart && c.ready {
		c.postStartState()
		return
	}
	c.onStart = false
	c.onDesktop = false
	c.pendingInURL = false
	c.crashReloaded = false
	target := nav.StartOrigin + "/"
	c.navURI = target
	c.runLater(func() {
		if c.closed {
			return
		}
		c.navigate(target)
	})
}

func (c *Controller) runLater(f func()) {
	if c.opts.RunLater != nil {
		c.opts.RunLater(f)
		return
	}
	f()
}

// SetScheme remembers the colour scheme for the start page and applies it when it is open.
func (c *Controller) SetScheme(id string) {
	if c == nil {
		return
	}
	c.scheme = webwindow.NormalizeScheme(id)
	c.applyStartScheme()
}

func (c *Controller) applyStartScheme() {
	if c.closed || !c.ready || c.view == 0 || !c.onStart || c.scheme == "" {
		return
	}
	script := `document.documentElement.setAttribute("data-scheme", "` + c.scheme + `");`
	p := webview.UTF16(script)
	hr := webview.Vcall(c.view, webview.ViewExecuteScript, uintptr(unsafe.Pointer(p)), 0)
	runtime.KeepAlive(p)
	runtime.KeepAlive(script)
	if webview.HRFailed(hr) {
		c.logf("could not apply the colour scheme to the start page (0x%08X)", uint32(hr))
	}
}

func (c *Controller) postStartState() {
	if c.closed || !c.ready || c.view == 0 || !c.onStart || c.startState == "" {
		return
	}
	p := webview.UTF16(c.startState)
	if hr := webview.Vcall(c.view, webview.ViewPostString, uintptr(unsafe.Pointer(p))); webview.HRFailed(hr) {
		c.logf("could not send start state: 0x%08X", uint32(hr))
	}
	runtime.KeepAlive(p)
}

// PostDesktop sends text to the app's own page, and only while that page is the one shown.
func (c *Controller) PostDesktop(text string) {
	if c.closed || !c.ready || c.view == 0 || !c.onDesktop {
		return
	}
	p := webview.UTF16(text)
	if hr := webview.Vcall(c.view, webview.ViewPostString, uintptr(unsafe.Pointer(p))); webview.HRFailed(hr) {
		c.logf("could not send to the page: 0x%08X", uint32(hr))
	}
	runtime.KeepAlive(p)
}

func (c *Controller) navigate(url string) {
	if c.closed || c.view == 0 {
		return
	}
	p := webview.UTF16(url)
	defer runtime.KeepAlive(p)
	if hr := webview.Vcall(c.view, webview.ViewNavigate, uintptr(unsafe.Pointer(p))); webview.HRFailed(hr) {
		c.logf("could not open the page (0x%08X)", uint32(hr))
	}
}

func (c *Controller) reload() {
	if c.closed || c.view == 0 {
		return
	}
	if hr := webview.Vcall(c.view, webview.ViewReload); webview.HRFailed(hr) {
		c.logf("could not reload the page (0x%08X)", uint32(hr))
	}
}

// Resize fits the WebView to the parent's client area. Zero sizes read it from Windows.
func (c *Controller) Resize(width, height int32) {
	if c == nil || c.closed || c.ctrl == 0 {
		return
	}
	if width <= 0 || height <= 0 {
		var r rect
		if ok, _, _ := getClientRect.Call(c.parent, uintptr(unsafe.Pointer(&r))); ok != 0 {
			width, height = r.Right-r.Left, r.Bottom-r.Top
		}
	}
	if width <= 0 || height <= 0 {
		return
	}
	webview.PutBounds(c.ctrl, 0, 0, width, height)
}

// SetBounds places the WebView at (x, y) with the given size inside the parent.
func (c *Controller) SetBounds(x, y, width, height int32) {
	if c == nil || c.closed || c.ctrl == 0 || width <= 0 || height <= 0 {
		return
	}
	webview.PutBounds(c.ctrl, x, y, x+width, y+height)
}

// SetVisible shows or hides the WebView.
func (c *Controller) SetVisible(visible bool) {
	if c == nil || c.closed || c.ctrl == 0 {
		return
	}
	v := uintptr(0)
	if visible {
		v = 1
	}
	webview.Vcall(c.ctrl, webview.CtrlPutVisible, v)
}

// Moved tells the engine that the window moved, so its own dialogs follow.
func (c *Controller) Moved() {
	if c != nil && !c.closed && c.ctrl != 0 {
		webview.Vcall(c.ctrl, webview.CtrlParentMoved)
	}
}

// Focus puts the keyboard focus into the page.
func (c *Controller) Focus() {
	if c != nil && !c.closed && c.ctrl != 0 {
		webview.Vcall(c.ctrl, webview.CtrlMoveFocus, 0)
	}
}

// Destroy closes the engine; its processes end and the memory is free.
func (c *Controller) Destroy() {
	if c == nil || c.closed {
		return
	}
	c.closed = true
	if c.ctrl != 0 {
		webview.Vcall(c.ctrl, webview.CtrlClose)
	}
	for _, obj := range []uintptr{c.view, c.ctrl, c.env} {
		if obj != 0 {
			webview.Vcall(obj, webview.SlotRelease)
		}
	}
	c.view, c.ctrl, c.env = 0, 0, 0
}
