//go:build windows

package app

import (
	"crypto/x509"
	"encoding/pem"
	"runtime"
	"unsafe"

	"wintray/internal/desk/bridge"
	"wintray/internal/desk/nav"
	"wintray/internal/desk/probe"
	"wintray/internal/desk/start"
	"wintray/internal/webview"
)

func openInBrowser(url string) bool {
	op := webview.UTF16("open")
	target := webview.UTF16(url)
	r, _, _ := shellExecute.Call(0,
		uintptr(unsafe.Pointer(op)), uintptr(unsafe.Pointer(target)),
		0, 0, swShowNormal)
	runtime.KeepAlive(op)
	runtime.KeepAlive(target)
	return r > 32
}

func (c *Controller) navigationStarting(_, args uintptr) uintptr {
	if args == 0 || c.closed {
		return 0
	}
	uri := webview.ComString(args, 3)
	switch nav.MainFrame(c.origin, uri) {
	case nav.Desktop:
		webview.Vcall(args, 8, 1) // put_Cancel
		c.onDesktop = false
		if c.origin != "" {
			c.logf("sign-in finished, opened desktop")
			c.runLater(func() {
				if !c.closed && c.origin != "" {
					c.OpenServer(c.origin, "")
				}
			})
		}
	case nav.Allow:
		c.navURI = uri
		c.pendingStart = nav.IsStartOrigin(uri)
		if !c.pendingStart {
			c.onStart = false
		}
		if !onDesktopURL(c.origin, uri) {
			c.onDesktop = false
		}
	case nav.Refuse:
		webview.Vcall(args, 8, 1) // put_Cancel
		c.logRefused("navigation", uri)
	}
	return 0
}

func (c *Controller) navigationCompleted(_, args uintptr) uintptr {
	if args == 0 || c.closed {
		return 0
	}
	if webview.GetBool(args, 3) { // GetIsSuccess
		if c.pendingStart {
			c.onStart = true
			c.onDesktop = false
			c.pendingStart = false
			c.postStartState()
		} else {
			c.onStart = false
			if onDesktopURL(c.origin, c.navURI) {
				c.onDesktop = true
				if c.opts.OnDesktop != nil {
					c.opts.OnDesktop()
				}
				if c.pendingPlace != "" && c.pendingInURL {
					c.schedulePendingCheck()
				}
			} else {
				c.onDesktop = false
			}
		}
		return 0
	}
	status := webview.GetUint32(args, 4) // GetWebErrorStatus
	if status == 14 {                    // OPERATION_CANCELED
		return 0
	}
	if c.pendingStart {
		c.pendingStart = false
		c.logf("[error] start page did not load")
		return 0
	}
	reason := nav.WebErrorReason(status)
	c.logf("server page failed: %s (status %d)", reason, status)
	if c.opts.OnAway != nil && c.origin != "" {
		c.opts.OnAway(c.origin, reason, nav.WebErrorRetry(status))
	} else {
		c.ShowStart(c.origin, reason, false)
	}
	return 0
}

func (c *Controller) frameNavigationStarting(_, args uintptr) uintptr {
	if args != 0 && !c.closed {
		uri := webview.ComString(args, 3)
		webview.Vcall(args, 8, 1) // put_Cancel
		c.logRefused("frame navigation", uri)
	}
	return 0
}

func (c *Controller) historyChanged(_, _ uintptr) uintptr {
	if !c.closed && c.opts.OnPlaceChanged != nil {
		c.opts.OnPlaceChanged()
	}
	return 0
}

func (c *Controller) newWindowRequested(_, args uintptr) uintptr {
	if args == 0 || c.closed {
		return 0
	}
	uri := webview.ComString(args, 3)
	webview.Vcall(args, 6, 1)             // put_Handled: never open a window inside the app
	initiated := webview.GetBool(args, 8) // get_IsUserInitiated
	if nav.NewWindow(c.origin, uri) || nav.Outside(c.origin, uri, initiated) {
		if !openInBrowser(uri) {
			c.logCouldNotOpen()
		}
	} else {
		c.logRefused("new window", uri)
	}
	return 0
}

func (c *Controller) downloadStarting(_, args uintptr) uintptr {
	if args == 0 || c.closed {
		return 0
	}
	var op uintptr
	if webview.HRFailed(webview.Vcall(args, 3, uintptr(unsafe.Pointer(&op)))) || op == 0 {
		webview.Vcall(args, 5, 1) // put_Cancel
		webview.Vcall(args, 9, 1) // put_Handled
		c.logf("refused download")
		return 0
	}
	uri := webview.ComString(op, 9) // ICoreWebView2DownloadOperation GetUri
	webview.Vcall(op, webview.SlotRelease)
	// A file the page made itself (blob:) is allowed too, unless Windows would run it.
	page := false
	if nav.PageFile(c.origin, uri) {
		path := webview.ComString(args, 6) // get_ResultFilePath
		page = path != "" && !nav.ProgramFile(path)
	}
	if page || nav.SameOrigin(c.origin, uri) {
		c.logf("download started")
		return 0 // WebView2's normal download window
	}
	webview.Vcall(args, 5, 1) // put_Cancel
	webview.Vcall(args, 9, 1) // put_Handled
	c.logf("refused download")
	return 0
}

func (c *Controller) permissionRequested(_, args uintptr) uintptr {
	if args == 0 || c.closed {
		return 0
	}
	kind := webview.GetInt32(args, 4) // GetPermissionKind
	uri := webview.ComString(args, 3)
	initiated := webview.GetBool(args, 5) // GetIsUserInitiated
	// Clipboard read (6) only, for this server origin, after a click.
	if kind == 6 && initiated && nav.SameOrigin(c.origin, uri) {
		webview.Vcall(args, 7, 1) // put_State(ALLOW)
		return 0
	}
	webview.Vcall(args, 7, 2) // put_State(DENY)
	c.logf("refused permission %d", kind)
	return 0
}

func (c *Controller) processFailed(_, args uintptr) uintptr {
	if args == 0 || c.closed {
		return 0
	}
	kind := webview.GetInt32(args, 3) // GetProcessFailedKind
	c.logf("web engine process failed (kind %d)", kind)
	switch kind {
	case 1, 2: // the page's render process ended or stopped answering
		if !c.crashReloaded {
			c.crashReloaded = true
			c.logf("[warn] reloading the page after a crash")
			c.runLater(func() {
				if !c.closed {
					c.reload()
				}
			})
		} else {
			c.crashReloaded = false
			if c.opts.OnRenderFailed != nil {
				c.opts.OnRenderFailed()
			} else {
				c.ShowStart(c.origin, "The page stopped working. Try again.", false)
			}
		}
	case 0: // the browser process: this engine is dead and only a new one can show a page
		if c.opts.OnGone != nil {
			c.opts.OnGone()
		} else {
			c.ShowStart(c.origin, "The page stopped working. Try again.", false)
		}
	}
	return 0
}

func (c *Controller) certificateError(_, args uintptr) uintptr {
	if args == 0 || c.closed {
		return 0
	}
	uri := webview.ComString(args, 4) // GetRequestUri
	if c.accepted(args, uri) {
		webview.Vcall(args, 7, 0) // PutAction(ALWAYS_ALLOW)
		return 0
	}
	webview.Vcall(args, 7, 1) // PutAction(CANCEL): never offer to ignore it
	c.logf("refused navigation %s (certificate not trusted)", nav.PathOnly(uri))
	const reason = "The server's certificate is not trusted."
	if c.opts.OnAway != nil && c.origin != "" {
		c.opts.OnAway(c.origin, reason, false)
	} else {
		c.ShowStart(c.origin, reason, false)
	}
	return 0
}

// accepted says whether this is the server's own certificate that the person accepted before.
func (c *Controller) accepted(args uintptr, uri string) bool {
	if c.opts.Pin == nil || c.origin == "" || !nav.SameOrigin(c.origin, uri) {
		return false
	}
	pin := c.opts.Pin(c.origin)
	if pin == "" {
		return false
	}
	var cert uintptr
	if hr := webview.Vcall(args, 5, uintptr(unsafe.Pointer(&cert))); webview.HRFailed(hr) || cert == 0 { // GetServerCertificate
		return false
	}
	defer webview.Vcall(cert, webview.SlotRelease)
	block, _ := pem.Decode([]byte(webview.ComString(cert, 9))) // ToPemEncoding
	if block == nil {
		return false
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	return err == nil && probe.Accepted(leaf, pin)
}

func (c *Controller) messageReceived(_, args uintptr) uintptr {
	if args == 0 || c.closed {
		return 0
	}
	source := webview.ComString(args, 3)
	raw := webview.ComString(args, 5) // TryGetWebMessageAsString
	if start.SameOrigin(source) {
		if raw == "" || len(raw) > start.MaxMessage {
			c.logf("dropped start page message: empty or too long")
			return 0
		}
		msg, err := start.ParseMessage(raw)
		if err != nil {
			c.logf("dropped start page message: %v", err)
			return 0
		}
		switch msg.Action {
		case "ready":
			c.postStartState()
			if c.opts.OnOther != nil {
				c.opts.OnOther("state")
			}
		case "cancel":
			if c.opts.OnCancel != nil {
				c.opts.OnCancel()
			}
		case "trust":
			if c.opts.OnTrust != nil {
				c.opts.OnTrust()
			}
		case "code", "file", "check", "install":
			if c.opts.OnOther != nil {
				c.opts.OnOther(msg.Action)
			}
		case "connect":
			if c.opts.OnConnect != nil {
				c.opts.OnConnect(msg.Address)
			}
		}
		return 0
	}
	if bridge.AllowedSource(c.origin, source) {
		msg, err := bridge.ParseMessage(raw)
		if err != nil {
			c.logf("dropped page message: %v", err) // the reason only, never the message
			return 0
		}
		if c.opts.OnBridge != nil {
			c.opts.OnBridge(msg)
		}
		return 0
	}
	c.logf("dropped message from another page")
	return 0
}
