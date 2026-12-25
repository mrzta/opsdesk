//go:build windows

package app

import (
	"runtime"
	"strings"
	"unsafe"

	"wintray/internal/desk/nav"
	"wintray/internal/desk/page"
	"wintray/internal/desk/start"
	"wintray/internal/webview"
)

func (c *Controller) addFilter(pattern string) uintptr {
	p := webview.UTF16(pattern)
	defer runtime.KeepAlive(p)
	return webview.Vcall(c.view, webview.ViewAddResourceFilter, uintptr(unsafe.Pointer(p)), 0)
}

func (c *Controller) removeFilter(pattern string) uintptr {
	p := webview.UTF16(pattern)
	defer runtime.KeepAlive(p)
	return webview.Vcall(c.view, webview.ViewRemoveResourceFilter, uintptr(unsafe.Pointer(p)), 0)
}

func (c *Controller) setOrigin(origin string) bool {
	if c.origin == origin {
		return true
	}
	if c.origin != "" && c.view != 0 {
		c.removeFilter(c.origin + "/desktop/*")
	}
	c.origin = origin
	if origin != "" && c.view != 0 {
		if hr := c.addFilter(origin + "/desktop/*"); webview.HRFailed(hr) {
			c.logf("could not add the page filter (0x%08X)", uint32(hr))
			c.failHR("WebView2 refused the page filter", hr)
			return false
		}
	}
	return true
}

// resourceRequested answers every filtered request from memory. Only /desktop/ on the server
// origin and the fixed start page exist; unknown paths are 404 and never touch the network.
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
	urlPath, ok := nav.URLPath(uri)
	var res page.Response
	switch {
	case !ok:
		res = page.NotFound()
	case c.origin != "" && nav.SameOrigin(c.origin, uri) && strings.HasPrefix(urlPath, "/desktop/"):
		res = page.Resolve(method, urlPath)
	case nav.IsStartOrigin(uri):
		res = start.Resolve(method, urlPath)
		if res.Status == 200 && res.Body != nil && (urlPath == "/" || urlPath == "/index.html") {
			html := strings.Replace(string(res.Body), `<html lang="en">`,
				`<html lang="en" data-scheme="`+c.scheme+`">`, 1)
			res.Body = []byte(html)
		}
	default:
		c.logf("refused resource %s", nav.PathOnly(uri))
		res = page.NotFound()
	}
	c.respond(args, res)
	return 0
}

func (c *Controller) respond(args uintptr, res page.Response) {
	stream := webview.MemStream(res.Body)
	if stream != 0 {
		defer webview.Vcall(stream, webview.SlotRelease)
	}
	reason := webview.UTF16(res.Reason)
	headers := webview.UTF16(res.Headers())
	var resp uintptr
	hr := webview.Vcall(c.env, webview.EnvCreateResponse, stream, uintptr(res.Status),
		uintptr(unsafe.Pointer(reason)), uintptr(unsafe.Pointer(headers)), uintptr(unsafe.Pointer(&resp)))
	runtime.KeepAlive(reason)
	runtime.KeepAlive(headers)
	if webview.HRFailed(hr) || resp == 0 {
		c.logf("could not answer a request (0x%08X)", uint32(hr))
		return
	}
	defer webview.Vcall(resp, webview.SlotRelease)
	webview.Vcall(args, 5, resp) // put_Response
}

func (c *Controller) logRefused(what, uri string) {
	c.logf("refused %s %s", what, nav.PathOnly(uri))
}

func (c *Controller) logCouldNotOpen() {
	c.logf("could not open the browser")
}
