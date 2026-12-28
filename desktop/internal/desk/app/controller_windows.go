//go:build windows

package app

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"unsafe"

	"github.com/wailsapp/go-webview2/webviewloader"

	"wintray/internal/desk/bridge"
	"wintray/internal/safe"
	"wintray/internal/webview"
	webwindow "wintray/internal/window"
)

// ControllerOptions are what the full app gives its server view. Callbacks run on the UI
// thread, some of them inside a WebView2 callback.
type ControllerOptions struct {
	Logf           func(format string, a ...any)
	OnReady        func()
	OnConnect      func(address string)
	OnCancel       func()
	OnTrust        func()
	OnOther        func(way string)
	OnAway         func(origin, reason string, retry bool)
	Pin            func(origin string) string // an accepted certificate's SHA-256, or ""
	OnDesktop      func()
	OnFailed       func(reason string)
	OnGone         func()
	OnRenderFailed func()
	OnBridge       func(bridge.Message)
	OnPlaceChanged func()
	RunLater       func(func())
	DataDir        string
	Scheme         string
	OnZoom         func(factor float64)
}

// ICoreWebView2Controller calls beyond the shared ones in internal/webview.
const (
	ctrlGetZoomFactor  = 7
	ctrlAddZoomChanged = 9
)

// Controller is one hosted WebView2 for the server origin and the start page (UI thread).
type Controller struct {
	parent uintptr
	opts   ControllerOptions

	env  uintptr
	ctrl uintptr
	view uintptr

	origin        string
	onStart       bool
	pendingStart  bool
	navURI        string
	startState    string
	crashReloaded bool
	ready         bool
	closed        bool
	failed        bool

	pendingPlace string
	pendingInURL bool
	onDesktop    bool
	scheme       string
	zoom         float64
}

func (c *Controller) logf(format string, a ...any) {
	if c.opts.Logf != nil {
		c.opts.Logf(format, a...)
		return
	}
	log.Printf("desk: "+format, a...)
}

func (c *Controller) fail(reason string) { c.failWith(reason, reason) }

func (c *Controller) failHR(what string, hr uintptr) {
	c.failWith(what+".", fmt.Sprintf("%s (error 0x%08X)", what, uint32(hr)))
}

func (c *Controller) failWith(shown, logged string) {
	if c.closed || c.failed {
		return
	}
	c.failed = true
	c.logf("%s", logged)
	if c.opts.OnFailed != nil {
		c.opts.OnFailed(shown)
	}
}

// NewController starts WebView2 in DataDir and a controller in parent.
func NewController(parent uintptr, opts ControllerOptions) (*Controller, error) {
	if parent == 0 {
		return nil, errors.New("no window to host the page")
	}
	if ok, why, detail := webview.Available(); !ok {
		if detail != nil {
			return nil, fmt.Errorf("%s (%w)", why, detail)
		}
		return nil, errors.New(why)
	}
	if err := webview.EnsureCOM(); err != nil {
		return nil, err
	}
	dir := opts.DataDir
	if dir == "" || !filepath.IsAbs(dir) {
		return nil, errors.New("the browser data folder is unknown")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, errors.New("the browser data folder could not be created")
	}
	scheme := webwindow.NormalizeScheme(opts.Scheme)
	if err := os.Setenv("WEBVIEW2_DEFAULT_BACKGROUND_COLOR", webwindow.WindowBackground(scheme)); err != nil {
		log.Printf("desk: the first background colour could not be set: %v", err)
	}
	c := &Controller{parent: parent, opts: opts, scheme: scheme}
	err := webview.NewEnvironment(dir, func(code webviewloader.HRESULT, env *webviewloader.ICoreWebView2Environment) webviewloader.HRESULT {
		defer safe.Catch(c.logf, "page engine start", func(error) {
			c.fail("WebView2 could not start.")
		})
		c.environmentCompleted(code, env)
		return 0
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Controller) environmentCompleted(code webviewloader.HRESULT, env *webviewloader.ICoreWebView2Environment) {
	if c.closed {
		return
	}
	if code != 0 || env == nil {
		c.failHR("WebView2 could not start", uintptr(uint32(code)))
		return
	}
	c.env = uintptr(unsafe.Pointer(env))
	webview.Vcall(c.env, webview.SlotAddRef)
	handler := webview.NewHandler(func(r any) {
		c.fail("WebView2 could not open a controller.")
	}, func(code, ctrl uintptr) uintptr {
		return c.controllerCompleted(code, ctrl)
	})
	if hr := webview.NewController(c.env, c.parent, handler, false); webview.HRFailed(hr) {
		c.failHR("WebView2 could not open a controller", hr)
	}
}

func (c *Controller) controllerCompleted(code, ctrl uintptr) uintptr {
	if c.closed {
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
