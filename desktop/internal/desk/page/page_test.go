package page

import (
	"strings"
	"testing"
	"testing/fstest"
)

func TestPlaceholderWhenDistMissing(t *testing.T) {
	fsys := fstest.MapFS{}
	r := resolve(fsys, []byte("<h1>placeholder</h1>"), "GET", "/desktop/")
	if r.Status != 200 || r.ContentType != "text/html; charset=utf-8" || string(r.Body) != "<h1>placeholder</h1>" {
		t.Fatalf("placeholder answer = %+v", r)
	}
	if !strings.Contains(r.Headers(), "Cache-Control: no-store") || !strings.Contains(r.Headers(), "X-Content-Type-Options: nosniff") || !strings.Contains(r.Headers(), "Content-Security-Policy: "+CSP) {
		t.Fatalf("headers = %q", r.Headers())
	}
	if r := resolve(fsys, []byte("x"), "GET", "/desktop/app.css"); r.Status != 404 {
		t.Fatalf("missing asset = %d", r.Status)
	}
}

func TestServesRealDist(t *testing.T) {
	fsys := fstest.MapFS{
		"dist/index.html":    {Data: []byte("<html>real</html>")},
		"dist/assets/app.js": {Data: []byte("console.log(1)")},
		"dist/app.css":       {Data: []byte("body{}")},
		"dist/.keep":         {Data: nil},
	}
	cases := []struct {
		method string
		path   string
		status int
		ctype  string
		body   string
	}{
		{"GET", "/desktop/", 200, "text/html; charset=utf-8", "<html>real</html>"},
		{"GET", "/desktop/index.html", 200, "text/html; charset=utf-8", "<html>real</html>"},
		{"GET", "/desktop/assets/app.js", 200, "text/javascript; charset=utf-8", "console.log(1)"},
		{"GET", "/desktop/app.css", 200, "text/css; charset=utf-8", "body{}"},
		{"HEAD", "/desktop/app.css", 200, "text/css; charset=utf-8", ""},
		{"GET", "/desktop/app/devices/web-1/vpn", 200, "text/html; charset=utf-8", "<html>real</html>"},
		{"GET", "/desktop/missing.js", 404, "text/plain; charset=utf-8", "Not found\n"},
		{"GET", "/desktop/.keep", 404, "text/plain; charset=utf-8", "Not found\n"},
		{"GET", "/desktop/../secret", 404, "text/plain; charset=utf-8", "Not found\n"},
		{"GET", "/desktop/%2e%2e/secret", 404, "text/plain; charset=utf-8", "Not found\n"},
		{"GET", "/desktop//app.css", 404, "text/plain; charset=utf-8", "Not found\n"},
		{"GET", "/desktop", 404, "text/plain; charset=utf-8", "Not found\n"},
		{"GET", "/login", 404, "text/plain; charset=utf-8", "Not found\n"},
		{"POST", "/desktop/", 405, "text/plain; charset=utf-8", "Method not allowed\n"},
	}
	for _, c := range cases {
		r := resolve(fsys, []byte("placeholder"), c.method, c.path)
		if r.Status != c.status || r.ContentType != c.ctype || string(r.Body) != c.body {
			t.Errorf("%s %s = %d %q %q, want %d %q %q", c.method, c.path, r.Status, r.ContentType, r.Body, c.status, c.ctype, c.body)
		}
	}
	r := resolve(fsys, nil, "POST", "/desktop/")
	if !strings.Contains(r.Headers(), "Allow: GET, HEAD") || !strings.Contains(r.Headers(), "Content-Security-Policy: default-src 'none'") {
		t.Fatalf("405 headers = %q", r.Headers())
	}
}
