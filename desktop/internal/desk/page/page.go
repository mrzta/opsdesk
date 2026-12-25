// Package page serves the built desktop screens from memory under /desktop/ on the server's
// own origin. The folder internal/desk/page/dist is built by the frontend; dist-placeholder is used
// until then so tests, vet and builds always work.
package page

import (
	"embed"
	"io/fs"
	"path"
	"strings"
)

const CSP = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'self'; base-uri 'none'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; form-action 'self'"

//go:embed all:dist
var dist embed.FS

//go:embed dist-placeholder/index.html
var placeholderIndex []byte

// Response is one in-memory answer for WebView2.
type Response struct {
	Status      int
	Reason      string
	ContentType string
	Body        []byte
}

// Headers are the same for every embedded answer: no cache, no sniffing, strict CSP.
func (r Response) Headers() string {
	h := "Content-Type: " + r.ContentType + "\r\n" +
		"Cache-Control: no-store\r\n" +
		"X-Content-Type-Options: nosniff\r\n" +
		"Content-Security-Policy: " + CSP + "\r\n"
	if r.Status == 405 {
		h += "Allow: GET, HEAD\r\n"
	}
	return h
}

// NotFound is the answer for every unknown path.
func NotFound() Response {
	return Response{Status: 404, Reason: "Not Found", ContentType: "text/plain; charset=utf-8", Body: []byte("Not found\n")}
}

// MethodNotAllowed refuses anything but GET and HEAD.
func MethodNotAllowed() Response {
	return Response{Status: 405, Reason: "Method Not Allowed", ContentType: "text/plain; charset=utf-8", Body: []byte("Method not allowed\n")}
}

var types = map[string]string{
	".html":        "text/html; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".mjs":         "text/javascript; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".json":        "application/json; charset=utf-8",
	".map":         "application/json; charset=utf-8",
	".svg":         "image/svg+xml",
	".png":         "image/png",
	".ico":         "image/x-icon",
	".webmanifest": "application/manifest+json",
	".woff2":       "font/woff2",
	".woff":        "font/woff",
	".ttf":         "font/ttf",
	".wasm":        "application/wasm",
	".txt":         "text/plain; charset=utf-8",
}

func contentType(name string) string {
	if t, ok := types[strings.ToLower(path.Ext(name))]; ok {
		return t
	}
	return "application/octet-stream"
}

// Resolve answers a request for the app's screens. Only /desktop/... is served; everything
// else is 404, and an unknown path under /desktop/ is 404 too.
func Resolve(method, urlPath string) Response {
	return resolve(dist, placeholderIndex, method, urlPath)
}

func resolve(fsys fs.FS, placeholder []byte, method, urlPath string) Response {
	if method != "GET" && method != "HEAD" {
		return MethodNotAllowed()
	}
	if !strings.HasPrefix(urlPath, "/desktop/") {
		return NotFound()
	}
	rel := strings.TrimPrefix(urlPath, "/desktop/")
	if rel == "" || rel == "app" || strings.HasPrefix(rel, "app/") { // the page itself reads the address
		rel = "index.html"
	}
	if strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\x00\r\n") {
		return NotFound()
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") || strings.Contains(seg, "\\") {
			return NotFound()
		}
	}
	var body []byte
	if rel == "index.html" {
		data, err := fs.ReadFile(fsys, "dist/index.html")
		if err != nil || len(data) == 0 {
			body = placeholder
		} else {
			body = data
		}
	} else {
		data, err := fs.ReadFile(fsys, "dist/"+rel)
		if err != nil {
			return NotFound()
		}
		body = data
	}
	res := Response{Status: 200, Reason: "OK", ContentType: contentType(rel), Body: body}
	if method == "HEAD" {
		res.Body = nil
	}
	return res
}
