// Package nav holds the one set of rules deciding where the window may go.
package nav

import (
	"net/url"
	"strconv"
	"strings"

	"wintray/brand"
)

// StartOrigin is the fixed in-memory start page name.
const StartOrigin = "https://start.opsdesk-app"

// Verdict is what the main frame may do with a navigation target.
type Verdict int

const (
	// Allow lets the main frame load the target.
	Allow Verdict = iota
	// Desktop replaces a server /app page with the app's own /desktop/ page.
	Desktop
	// Refuse cancels the navigation.
	Refuse
)

type origin struct {
	scheme string
	host   string
	port   string
}

func parseOrigin(raw string) (origin, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Host == "" {
		return origin{}, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		return origin{}, false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return origin{}, false
	}
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	} else {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return origin{}, false
		}
		port = strconv.Itoa(n)
	}
	return origin{scheme: scheme, host: host, port: port}, true
}

func parseURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Host == "" {
		return nil, false
	}
	return u, true
}

func sameOrigin(a origin, u *url.URL) bool {
	o, ok := parseOrigin(u.String())
	if !ok {
		return false
	}
	return a == o
}

// SameOrigin reports whether raw has exactly the same https scheme, host and port as origin.
func SameOrigin(origin, raw string) bool {
	a, ok := parseOrigin(origin)
	if !ok || a.scheme != "https" {
		return false
	}
	u, ok := parseURL(raw)
	return ok && sameOrigin(a, u)
}

// IsStartOrigin reports whether raw belongs to the fixed start page name.
func IsStartOrigin(raw string) bool {
	return SameOrigin(StartOrigin, raw)
}

// URLPath returns the decoded path of raw, without query or fragment.
func URLPath(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	return u.Path, true
}

// PathOnly is what may be written to the log for a refused URL: its path, never its query.
func PathOnly(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(invalid)"
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	p = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, p)
	if len(p) > 160 {
		p = p[:160]
	}
	return p
}

func startPathOK(path string) bool {
	switch path {
	case "/", "/index.html", "/start.css", "/start.js":
		return true
	}
	return false
}

func loginPathOK(path string) bool {
	switch {
	case path == "/login" || strings.HasPrefix(path, "/login/"):
		return true
	case strings.HasPrefix(path, "/static/"):
		return true
	case path == "/manifest.webmanifest":
		return true
	case path == "/setup":
		return true
	}
	return false
}

// MainFrame decides a main-frame navigation. serverOrigin is "" when no server is configured.
func MainFrame(serverOrigin, raw string) Verdict {
	u, ok := parseURL(raw)
	if !ok {
		return Refuse
	}
	if o, ok := parseOrigin(u.String()); ok && o.scheme == "https" && o.host == "start.opsdesk-app" && o.port == "443" {
		if startPathOK(u.Path) {
			return Allow
		}
		return Refuse
	}
	if serverOrigin == "" {
		return Refuse
	}
	server, ok := parseOrigin(serverOrigin)
	if !ok || server.scheme != "https" || !sameOrigin(server, u) {
		return Refuse
	}
	path := u.Path
	esc := u.EscapedPath()
	if strings.ContainsAny(esc, "\\\x00") {
		return Refuse
	}
	lowerEsc := strings.ToLower(esc)
	if strings.Contains(lowerEsc, "%2f") || strings.Contains(lowerEsc, "%5c") {
		return Refuse
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return Refuse
		}
	}
	switch {
	case path == "/app" || strings.HasPrefix(path, "/app/"):
		return Desktop
	case strings.HasPrefix(path, "/desktop/"):
		return Allow
	case loginPathOK(path):
		return Allow
	}
	return Refuse
}

// NewWindow reports whether a window.open or target=_blank target goes to the default browser.
func NewWindow(serverOrigin, raw string) bool {
	if serverOrigin == "" {
		return false
	}
	return SameOrigin(serverOrigin, raw)
}

// Outside reports whether a new window for an address that is not the server's own goes to the
// default browser: http or https, no user name or password, and only after the person's own click.
func Outside(serverOrigin, raw string, userInitiated bool) bool {
	if serverOrigin == "" || !userInitiated || IsStartOrigin(raw) {
		return false
	}
	u, ok := parseURL(raw)
	return ok && u.Hostname() != "" && (u.Scheme == "http" || u.Scheme == "https")
}

// PageFile reports whether raw is a blob: address made by a page of exactly the server's origin.
func PageFile(serverOrigin, raw string) bool {
	inner, ok := strings.CutPrefix(raw, "blob:")
	return ok && SameOrigin(serverOrigin, inner)
}

// ProgramFile reports whether Windows would run a file of this name, or path, when opened.
func ProgramFile(name string) bool {
	name = name[strings.LastIndexAny(name, `/\`)+1:]
	name = strings.ToLower(strings.TrimRight(name, ". ")) // Windows drops trailing dots and spaces
	switch name[strings.LastIndex(name, ".")+1:] {
	case "exe", "com", "scr", "pif", "cpl", "dll", "msi", "msp", "mst", "msc", "msix", "msixbundle",
		"appx", "appxbundle", "appinstaller", "application", "bat", "cmd", "ps1", "psm1", "psd1",
		"js", "jse", "vbs", "vbe", "ws", "wsf", "wsh", "hta", "jar", "lnk", "url", "scf", "reg",
		"inf", "chm", "gadget", "settingcontent-ms":
		return true
	}
	return false
}

// WebErrorReason turns a WebView2 navigation failure status into a clear sentence.
func WebErrorReason(status uint32) string {
	switch status {
	case 1, 2, 3, 4, 5:
		return "The server's certificate is not trusted."
	case 13:
		return "The server name could not be found. Check the spelling."
	case 8:
		return "There is no " + brand.This.Name + " server at that address."
	default:
		return "The server did not answer. Is the VPN on?"
	}
}

// WebErrorRetry says whether waiting may mend a navigation failure: no answer, a lost
// connection or a name not found, as while the VPN is off. A refused certificate, a server that
// is not OpsDesk, a failed redirect, a sign-in demand or an unknown failure is not.
func WebErrorRetry(status uint32) bool {
	switch status {
	case 6, 7, 9, 10, 11, 12, 13: // unreachable, timeout, aborted, reset, disconnected, cannot connect, name not resolved
		return true
	}
	return false
}
