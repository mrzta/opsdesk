package server

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	staticCache = "public, max-age=31536000, immutable"
	builtFiles  = "/static/app/assets/" // file names that change with their content
)

// What a page says about an error, in the words Python's server used.
var statusText = map[int]string{
	400: "The browser (or proxy) sent a request that this server could not understand.",
	403: "You don't have the permission to access the requested resource. It is either read-protected or not readable by the server.",
	404: "The requested URL was not found on the server. If you entered the URL manually please check your spelling and try again.",
	405: "The method is not allowed for the requested URL.",
	500: "The server encountered an internal error and was unable to complete your request. Either the server is overloaded or there is an error in the application.",
	502: "The proxy server received an invalid response from an upstream server.",
}

// httpError is a page, or JSON for whoever asked under /api/. An empty message is the usual one.
func (s *Server) httpError(w http.ResponseWriter, at string, status int, message string) {
	if message == "" {
		message = statusText[status]
	}
	name := http.StatusText(status)
	switch {
	case strings.HasPrefix(at, "/api/v1/"):
		writeV1Error(w, status, strings.ReplaceAll(strings.ToLower(name), " ", "_"), message)
	case strings.HasPrefix(at, "/api/"):
		writeJSON(w, status, map[string]string{"error": message})
	default:
		s.renderTemplate(w, "notice.html", status, pageData{Title: name, Message: message, Home: status != 400})
	}
}

// noRoute answers what no route takes: another method would do, or there is nothing.
func (s *Server) noRoute(mux *http.ServeMux) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		status := http.StatusNotFound
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			other := r.Clone(r.Context())
			other.Method = method
			if _, pattern := mux.Handler(other); pattern != "/" && pattern != "" {
				status = http.StatusMethodNotAllowed
			}
		}
		s.httpError(w, r.URL.Path, status, "")
	}
}

// redirect also says in the page where to go.
func redirect(w http.ResponseWriter, target string, status int) {
	w.Header().Set("Location", target)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	at := html.EscapeString(target)
	_, _ = fmt.Fprintf(w, "<!doctype html>\n<html lang=en>\n<title>Redirecting...</title>\n<h1>Redirecting...</h1>\n"+
		"<p>You should be redirected automatically to the target URL: <a href=\"%s\">%s</a>. If not, click the link.\n", at, at)
}

func (s *Server) staticDir() string { return filepath.Join(s.Config.Root, "static") }

// Static is the address of a static file with its version, so that a browser may keep it for a year.
func (p pageData) Static(name string) string { return staticURL(p.static, name) }

func staticURL(dir, name string) string {
	at := "/static/" + name
	if st, err := os.Stat(filepath.Join(dir, name)); err == nil {
		at += fmt.Sprintf("?v=%d-%d", st.ModTime().Unix(), st.Size())
	}
	return at
}

// handleApp is the interface: one page, whatever the address, that talks to /api/v1.
func (s *Server) handleApp(w http.ResponseWriter, _ *http.Request) {
	data, err := os.ReadFile(filepath.Join(s.staticDir(), "app", "index.html"))
	if err != nil {
		s.renderTemplate(w, "notice.html", http.StatusServiceUnavailable, pageData{
			Title: "Not built", Message: "OpsDesk's interface is not built. Run sh frontend/build.sh, then reload.",
		})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func (s *Server) handleManifest(w http.ResponseWriter, _ *http.Request) {
	icon := func(name, sizes, kind, purpose string) map[string]string {
		out := map[string]string{"src": staticURL(s.staticDir(), name), "sizes": sizes, "type": kind}
		if purpose != "" {
			out["purpose"] = purpose
		}
		return out
	}
	w.Header().Set("Content-Type", "application/manifest+json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id": "/", "name": "OpsDesk", "short_name": "OpsDesk", "start_url": "/", "scope": "/",
		"display": "standalone", "background_color": "#161412", "theme_color": "#161412",
		"icons": []map[string]string{
			icon("icon.svg", "any", "image/svg+xml", "any"),
			icon("icon-192.png", "192x192", "image/png", "any"),
			icon("icon-512.png", "512x512", "image/png", "any"),
			icon("icon-maskable.png", "512x512", "image/png", "maskable"),
			icon("icon-180.png", "180x180", "image/png", ""),
		},
	})
}

var staticTypes = map[string]string{
	".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml; charset=utf-8",
	".html": "text/html; charset=utf-8", ".png": "image/png", ".woff2": "font/woff2", ".json": "application/json",
}

// handleStatic serves the files of the pages. Only these are compressed: a page holds a CSRF token, and
// compressing a secret next to text that others choose gives it away (BREACH).
func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/static/")
	f, err := os.OpenInRoot(s.staticDir(), filepath.FromSlash(name))
	if err != nil {
		s.httpError(w, r.URL.Path, http.StatusNotFound, "")
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		s.httpError(w, r.URL.Path, http.StatusNotFound, "")
		return
	}
	h, version := w.Header(), fmt.Sprintf("%d-%d", st.ModTime().Unix(), st.Size())
	h.Set("Cache-Control", "no-cache")
	if r.URL.Query().Get("v") != "" || strings.HasPrefix(r.URL.Path, builtFiles) {
		h.Set("Cache-Control", staticCache)
	}
	h.Set("Content-Disposition", "inline; filename="+path.Base(name))
	kind := staticTypes[path.Ext(name)]
	if kind != "" {
		h.Set("Content-Type", kind)
	}
	text := strings.HasPrefix(kind, "text/css") || strings.HasPrefix(kind, "text/javascript") || strings.HasPrefix(kind, "image/svg")
	if !text || !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		h.Set("ETag", strconv.Quote(version))
		http.ServeContent(w, r, name, st.ModTime(), f)
		return
	}
	packed, err := s.packed(name+" "+version, f)
	if err != nil {
		s.httpError(w, r.URL.Path, http.StatusInternalServerError, "")
		return
	}
	h.Set("ETag", "W/"+strconv.Quote(version))
	h.Set("Content-Encoding", "gzip")
	h.Add("Vary", "Accept-Encoding")
	r.Header.Del("Range")
	http.ServeContent(w, r, name, st.ModTime(), bytes.NewReader(packed))
}

// packed is a file compressed, kept for as long as the file stays the same.
func (s *Server) packed(key string, f io.Reader) ([]byte, error) {
	if done, ok := s.gzipped.Load(key); ok {
		return done.([]byte), nil
	}
	var buf bytes.Buffer
	z, _ := gzip.NewWriterLevel(&buf, 6)
	if _, err := io.Copy(z, f); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	s.gzipped.Store(key, buf.Bytes())
	return buf.Bytes(), nil
}

func attachment(name string) string { return "attachment; filename*=UTF-8''" + url.PathEscape(name) }

func (s *Server) nowSeconds() int64 {
	if s.Now != nil {
		return s.Now().Unix()
	}
	return time.Now().Unix()
}
