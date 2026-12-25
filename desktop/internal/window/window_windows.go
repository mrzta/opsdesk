//go:build windows

// Package window is the app's window, hosted in Microsoft Edge WebView2. It never decides
// anything: state.go makes the view, actions.go checks the messages and internal/ui runs the
// same commands as the menu.
//
// The COM calls go by vtable slot. A derived interface carries every slot of its bases, so the
// slots below are counted from IUnknown (0 to 2) through the whole chain. The library's
// generated bindings for derived interfaces leave the base slots out, so they are not used.
package window

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/wailsapp/go-webview2/webviewloader"
	"golang.org/x/sys/windows"

	"wintray/brand"
	"wintray/internal/safe"
	"wintray/internal/webview"
)

const (
	hostName = "tray.window"
	rootURL  = "https://" + hostName + "/"
	csp      = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'none'; font-src 'none'; frame-src 'none'; child-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'"
)

var (
	user32GetClientRect = windows.NewLazySystemDLL("user32.dll").NewProc("GetClientRect")
)

// Options are what the UI gives the host. There is no token or VPN configuration here. All
// callbacks run on the UI thread, some of them inside a WebView2 callback.
type Options struct {
	Logf      func(format string, a ...any)
	OnAction  func(Action)
	OnFailed  func(reason string) // the engine could not be set up: the menu is needed
	OnCrashed func()              // it stopped later: only the window closes
	OnReady   func()
	Scheme    string // colour scheme id for the first paint and the index attribute
}

// Controller is one hosted WebView2 on the UI thread.
type Controller struct {
	parent uintptr
	opts   Options
	env    uintptr
	ctrl   uintptr
	view   uintptr
	state  []byte
	scheme string
	ready  bool
	closed bool
}

// Available says whether the WebView2 runtime is on this PC, and why not.
func Available() (bool, string) {
	ok, why, err := webview.Available()
	if err != nil {
		return false, "Microsoft Edge WebView2 could not be checked: " + err.Error()
	}
	return ok, why
}

// DataDir is the window's private browser folder, "" when LOCALAPPDATA is not set.
func DataDir() string {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		return ""
	}
	return filepath.Join(local, brand.This.Folder, "window")
}

func (c *Controller) logf(format string, a ...any) {
	if c.opts.Logf != nil {
		c.opts.Logf(format, a...)
		return
	}
	log.Printf("window: "+format, a...)
}

// fail reports that the window can not be used.
func (c *Controller) fail(reason string) {
	if c.closed {
		return
	}
	c.logf("closed: %s", reason)
	if c.opts.OnFailed != nil {
		c.opts.OnFailed(reason)
	}
}

func (c *Controller) failHR(what string, hr uintptr) {
	c.fail(fmt.Sprintf("%s (error 0x%08X)", what, uint32(hr)))
}

// New starts a WebView2 environment and controller inside parent. It returns before the engine
// is ready; OnReady or OnFailed follows. The caller's thread must be locked and pump messages.
func New(parent uintptr, opts Options) (*Controller, error) {
	if parent == 0 {
		return nil, errors.New("no window to host the page")
	}
	if ok, why := Available(); !ok {
		return nil, errors.New(why)
	}
	if err := webview.EnsureCOM(); err != nil {
		return nil, err
	}
	dir := DataDir()
	if !filepath.IsAbs(dir) {
		return nil, errors.New("the window data folder is unknown")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, errors.New("the window data folder could not be created")
	}
	// What shows before the page is drawn: app.css's --page, as AARRGGBB. The loader reads it
	// when the controller is made.
	scheme := NormalizeScheme(opts.Scheme)
	background := WindowBackground(scheme)
	c := &Controller{parent: parent, opts: opts, scheme: scheme}
	if err := os.Setenv("WEBVIEW2_DEFAULT_BACKGROUND_COLOR", background); err != nil {
		c.logf("the first background colour could not be set: %v", err)
	}
	h := &envHandler{c: c}
	err := webview.NewEnvironment(dir, h.EnvironmentCompleted)
	if err != nil {
		return nil, err
	}
	return c, nil
}

type envHandler struct{ c *Controller }

func (h *envHandler) EnvironmentCompleted(code webviewloader.HRESULT, env *webviewloader.ICoreWebView2Environment) webviewloader.HRESULT {
	c := h.c
	defer safe.Catch(c.logf, "window start", c.faulted)
	if c.closed {
		return 0
	}
	if code != 0 || env == nil {
		c.failHR("WebView2 could not start", uintptr(uint32(code)))
		return 0
	}
	c.env = uintptr(unsafe.Pointer(env))
	webview.Vcall(c.env, webview.SlotAddRef) // webviewloader releases its reference after this callback
	c.startController()
	return 0
}

// startController always asks for private mode. A runtime without it is too old for Windows 11.
func (c *Controller) startController() {
	env10 := webview.QI(c.env, webview.IIDEnvironment10)
	if env10 == 0 {
		c.fail("Microsoft Edge WebView2 is too old for a private window.")
		return
	}
	defer webview.Vcall(env10, webview.SlotRelease)
	var options uintptr
	if hr := webview.Vcall(env10, webview.EnvCreateControllerOptions, uintptr(unsafe.Pointer(&options))); webview.HRFailed(hr) || options == 0 {
		c.failHR("WebView2 could not set up private mode", hr)
		return
	}
	defer webview.Vcall(options, webview.SlotRelease)
	if hr := webview.Vcall(options, webview.OptionsPutInPrivate, 1); webview.HRFailed(hr) {
		c.failHR("WebView2 could not set up private mode", hr)
		return
	}
	handler := newHandler(c, c.controllerCompleted)
	if hr := webview.Vcall(env10, webview.EnvCreateWithOptions, c.parent, options, uintptr(unsafe.Pointer(handler))); webview.HRFailed(hr) {
		c.failHR("WebView2 could not open a controller", hr)
	}
}

func newHandler(c *Controller, invoke func(a, b uintptr) uintptr) *webview.Handler {
	return webview.NewHandler(func(r any) {
		if c != nil {
			c.logf("window event failed: %v", r)
			c.faulted(nil)
		}
	}, invoke)
}

func (c *Controller) faulted(error) {
	c.fail("The window ran into a fault and was closed.")
}

func (c *Controller) controllerCompleted(code, ctrl uintptr) uintptr {
	if c.closed { // the window went away while the engine was starting
		if !webview.HRFailed(code) && ctrl != 0 {
			webview.Vcall(ctrl, webview.CtrlClose)
		}
		return 0
	}
	if webview.HRFailed(code) || ctrl == 0 {
		c.failHR("WebView2 could not open a controller", code)
		return 0
	}
	webview.Vcall(ctrl, webview.SlotAddRef)
	c.ctrl = ctrl
	var view uintptr
	if hr := webview.Vcall(ctrl, webview.CtrlGetWebView, uintptr(unsafe.Pointer(&view))); webview.HRFailed(hr) || view == 0 {
		c.failHR("WebView2 did not give its page", hr)
		return 0
	}
	c.view = view // already counted by the getter
	c.configure()
	return 0
}

// lock turns off what the page must not have. Any refusal means no window.
func (c *Controller) lock() bool {
	var settings uintptr
	if hr := webview.Vcall(c.view, webview.ViewGetSettings, uintptr(unsafe.Pointer(&settings))); webview.HRFailed(hr) || settings == 0 {
		c.failHR("WebView2 did not give its settings", hr)
		return false
	}
	defer webview.Vcall(settings, webview.SlotRelease)
	put := func(obj uintptr, slot int, on bool) bool {
		var v uintptr
		if on {
			v = 1
		}
		if hr := webview.Vcall(obj, slot, v); webview.HRFailed(hr) {
			c.failHR(fmt.Sprintf("WebView2 refused setting %d", slot), hr)
			return false
		}
		return true
	}
	if !put(settings, webview.PutScript, true) || !put(settings, webview.PutWebMessage, true) {
		return false
	}
	for _, slot := range []int{webview.PutScriptDialogs, webview.PutStatusBar, webview.PutDevTools, webview.PutContextMenus, webview.PutHostObjects, webview.PutZoomControl, webview.PutErrorPage} {
		if !put(settings, slot, false) {
			return false
		}
	}
	for _, more := range []struct {
		iid   string
		slots []int
	}{
		{webview.IIDSettings3, []int{webview.PutAcceleratorKeys}},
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

	var token int64
	for _, e := range []struct {
		obj     uintptr
		slot    int
		handler func(sender, args uintptr) uintptr
	}{
		{c.view, webview.ViewAddNavigation, c.navigationStarting},
		{c.view, webview.ViewAddFrameNav, c.frameNavigationStarting},
		{c.view, webview.ViewAddPermission, c.permissionRequested},
		{c.view, webview.ViewAddProcessFailed, c.processFailed},
		{c.view, webview.ViewAddMessage, c.messageReceived},
		{c.view, webview.ViewAddNewWindow, c.newWindowRequested},
		{c.view, webview.ViewAddResource, c.resourceRequested},
		{view4, webview.View4AddDownload, c.downloadStarting},
	} {
		if hr := webview.Vcall(e.obj, e.slot, uintptr(unsafe.Pointer(newHandler(c, e.handler))), uintptr(unsafe.Pointer(&token))); webview.HRFailed(hr) {
			c.failHR(fmt.Sprintf("WebView2 refused event %d", e.slot), hr)
			return false
		}
	}
	// Every request, of every kind (context 0), is answered from memory or refused.
	if hr := webview.Vcall(c.view, webview.ViewAddResourceFilter, uintptr(unsafe.Pointer(webview.UTF16("*"))), 0); webview.HRFailed(hr) {
		c.failHR("WebView2 refused the resource filter", hr)
		return false
	}
	return true
}

func (c *Controller) configure() {
	if !c.lock() || !c.listen() {
		return
	}
	c.Resize(0, 0)
	c.SetVisible(true)
	if hr := webview.Vcall(c.view, webview.ViewNavigate, uintptr(unsafe.Pointer(webview.UTF16(rootURL)))); webview.HRFailed(hr) {
		c.failHR("WebView2 could not open the page", hr)
		return
	}
	c.ready = true
	if c.opts.OnReady != nil {
		c.opts.OnReady()
	}
}

// SetView sends the one JSON view to the page, now or when it asks.
func (c *Controller) SetView(data []byte) {
	if c == nil || c.closed {
		return
	}
	if bytes.Equal(c.state, data) {
		return // the page has it, or gets it when it asks
	}
	c.state = append(c.state[:0], data...)
	c.post()
}

func (c *Controller) post() {
	if !c.ready || c.closed || len(c.state) == 0 {
		return
	}
	if hr := webview.Vcall(c.view, webview.ViewPostString, uintptr(unsafe.Pointer(webview.UTF16(string(c.state))))); webview.HRFailed(hr) {
		c.logf("could not send the view: 0x%08X", uint32(hr))
	}
}

// SetScheme remembers the current colour scheme for the index attribute on the next load.
func (c *Controller) SetScheme(id string) {
	if c == nil {
		return
	}
	c.scheme = NormalizeScheme(id)
}

// SetVisible shows or hides the WebView.
func (c *Controller) SetVisible(visible bool) {
	if c == nil || c.closed || c.ctrl == 0 {
		return
	}
	var v uintptr
	if visible {
		v = 1
	}
	webview.Vcall(c.ctrl, webview.CtrlPutVisible, v)
}

// Resize fits the WebView to the parent's client area. Zero sizes read it from Windows.
func (c *Controller) Resize(width, height int32) {
	if c == nil || c.closed || c.ctrl == 0 {
		return
	}
	if width <= 0 || height <= 0 {
		var r rect
		if ok, _, _ := user32GetClientRect.Call(c.parent, uintptr(unsafe.Pointer(&r))); ok != 0 {
			width, height = r.Right-r.Left, r.Bottom-r.Top
		}
	}
	if width <= 0 || height <= 0 {
		return
	}
	putBounds(c.ctrl, &rect{Right: width, Bottom: height})
}

// SetBounds places the WebView at (x, y) with the given size inside its parent.
func (c *Controller) SetBounds(x, y, width, height int32) {
	if c == nil || c.closed || c.ctrl == 0 || width <= 0 || height <= 0 {
		return
	}
	b := rect{Left: x, Top: y, Right: x + width, Bottom: y + height}
	putBounds(c.ctrl, &b)
}

// Moved tells the engine that the window moved, so its own popups follow.
func (c *Controller) Moved() {
	if c != nil && !c.closed && c.ctrl != 0 {
		webview.Vcall(c.ctrl, webview.CtrlParentMoved)
	}
}

// Focus puts the keyboard focus into the page.
func (c *Controller) Focus() {
	if c != nil && !c.closed && c.ctrl != 0 {
		webview.Vcall(c.ctrl, webview.CtrlMoveFocus, 0) // programmatic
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
	c.view, c.ctrl, c.env, c.state = 0, 0, 0, nil
}

// ---- events ----

func (c *Controller) navigationStarting(_, args uintptr) uintptr {
	if args == 0 {
		return 0
	}
	uri := webview.ComString(args, 3)
	if uri == rootURL || uri == rootURL+"index.html" {
		return 0
	}
	c.logf("refused navigation to %q", Clean(uri, 160))
	webview.Vcall(args, 8, 1) // put_Cancel
	return 0
}

func (c *Controller) frameNavigationStarting(_, args uintptr) uintptr {
	if args != 0 {
		c.logf("refused frame navigation")
		webview.Vcall(args, 8, 1) // put_Cancel
	}
	return 0
}

func (c *Controller) newWindowRequested(_, args uintptr) uintptr {
	if args != 0 {
		c.logf("refused new window")
		webview.Vcall(args, 6, 1) // put_Handled
	}
	return 0
}

func (c *Controller) downloadStarting(_, args uintptr) uintptr {
	if args != 0 {
		c.logf("refused download")
		webview.Vcall(args, 5, 1) // put_Cancel
		webview.Vcall(args, 9, 1) // put_Handled
	}
	return 0
}

func (c *Controller) permissionRequested(_, args uintptr) uintptr {
	if args != 0 {
		c.logf("refused permission request")
		webview.Vcall(args, 7, 2) // put_State(deny)
	}
	return 0
}

func (c *Controller) processFailed(_, args uintptr) uintptr {
	if args == 0 || c.closed {
		return 0
	}
	var kind int32
	webview.Vcall(args, 3, uintptr(unsafe.Pointer(&kind)))
	c.logf("a web engine process failed (kind %d)", kind)
	// 0 is the browser and 1 the page's process. Windows restarts the other kinds itself.
	if kind <= 1 && c.opts.OnCrashed != nil {
		c.opts.OnCrashed()
	}
	return 0
}

func (c *Controller) messageReceived(_, args uintptr) uintptr {
	if args == 0 || c.closed {
		return 0
	}
	if source := webview.ComString(args, 3); !sameOrigin(source) {
		c.logf("dropped message from %q", Clean(source, 120))
		return 0
	}
	msg := webview.ComString(args, 5) // TryGetWebMessageAsString
	if msg == "" || len(msg) > MaxMessage {
		c.logf("dropped message of %d bytes", len(msg))
		return 0
	}
	action, err := ParseAction(msg)
	switch {
	case err != nil:
		c.logf("dropped message: %v", err)
	case action.Name == "ready":
		c.post()
	case c.opts.OnAction != nil:
		c.opts.OnAction(action)
	}
	return 0
}

func sameOrigin(source string) bool {
	u, err := url.Parse(source)
	return err == nil && u.User == nil && u.Scheme == "https" && strings.EqualFold(u.Host, hostName)
}

func (c *Controller) resourceRequested(_, args uintptr) uintptr {
	if args == 0 || c.closed {
		return 0
	}
	var req uintptr
	if webview.HRFailed(webview.Vcall(args, 3, uintptr(unsafe.Pointer(&req)))) || req == 0 {
		return 0
	}
	defer webview.Vcall(req, webview.SlotRelease)
	uri := webview.ComString(req, 3)
	method := webview.ComString(req, 5)
	status, reason, contentType, body := 403, "Forbidden", "", []byte(nil)
	if (method == "GET" || method == "HEAD") && sameOrigin(uri) {
		u, _ := url.Parse(uri) // sameOrigin parsed it
		status, reason = 200, "OK"
		switch u.Path {
		case "/", "/index.html":
			contentType, body = "text/html; charset=utf-8", assetIndex
			if c.scheme != "" {
				body = bytes.Replace(body, []byte(`<html lang="en">`), []byte(`<html lang="en" data-scheme="`+c.scheme+`">`), 1)
			}
		case "/app.css":
			contentType, body = "text/css; charset=utf-8", assetCSS
		case "/app.js":
			contentType, body = "text/javascript; charset=utf-8", assetJS
		default:
			status, reason = 404, "Not Found"
		}
	} else {
		c.logf("refused resource %q", Clean(uri, 160))
	}
	headers := ""
	if status == 200 {
		headers = "Content-Type: " + contentType + "\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: " + csp + "\r\n"
	}
	stream := webview.MemStream(body)
	if stream != 0 {
		defer webview.Vcall(stream, webview.SlotRelease)
	}
	var resp uintptr
	hr := webview.Vcall(c.env, webview.EnvCreateResponse, stream, uintptr(status), uintptr(unsafe.Pointer(webview.UTF16(reason))),
		uintptr(unsafe.Pointer(webview.UTF16(headers))), uintptr(unsafe.Pointer(&resp)))
	if webview.HRFailed(hr) || resp == 0 {
		c.logf("could not answer %q: 0x%08X", Clean(uri, 120), uint32(hr))
		return 0
	}
	defer webview.Vcall(resp, webview.SlotRelease)
	webview.Vcall(args, 5, resp) // put_Response
	return 0
}

type rect struct{ Left, Top, Right, Bottom int32 }
