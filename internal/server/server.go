// Package server exposes the Go HTTP API matching opsdesk/web/.
//
// Security model (fail-closed):
//   - Public routes: GET /api/health, GET /manifest.webmanifest, GET /sw.js,
//     /login, /login/2fa, /login/passkey*, /setup, /i/*, /pc/join.
//   - 4.1.0 web interface switch (<state>/web-interface-off): when off, browser
//     HTML requests get 403 for pages, /login, and /setup; JSON sign-in, /api/*,
//     /api/stream, /pc/join, and /i/* remain reachable.
//   - Bearer app tokens (Authorization: Bearer ...) are judged strictly by the
//     token alone (never fall back to a session cookie) and restricted to the
//     exact allowlist in internal/apptokens.
//   - Browser/session requests require an active session unless OPSDESK_VPN_AUTH=none,
//     and POST requests require a matching X-CSRF-Token header.
package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/helper"
)

const (
	apiV1Version    = 1
	streamHeartbeat = 15 * time.Second
	streamCheck     = 5 * time.Second
	streamMaxLife   = 1800 * time.Second
	maxAppStreams   = 6
)

type ctxKey string

const (
	ctxAppToken ctxKey = "app_token"
	ctxSession  ctxKey = "session"
)

// Session represents an authenticated browser or app session.
type Session struct {
	User      string
	CSRFToken string
}

// SessionChecker resolves an authenticated session from an incoming request.
type SessionChecker interface {
	SessionFromRequest(r *http.Request) *Session
}

// Server serves the migrated OpsDesk HTTP endpoints.
type Server struct {
	Config         config.Config
	Helper         helper.Client
	Registry       *core.Registry
	AppTokens      *apptokens.Store
	Sessions       SessionChecker
	Now            func() time.Time
	PythonUpstream *url.URL

	streamMu    sync.Mutex
	openStreams int
}

// New constructs a Server with the real 4.1.0 operations currently ported to Go.
func New(cfg config.Config, hc helper.Client) *Server {
	reg := core.NewRegistry()
	core.RegisterHealth(reg)
	core.RegisterClients(reg)

	if hc != nil {
		if _, alreadyCached := hc.(*helper.CachedClient); !alreadyCached {
			hc = helper.NewCachedClient(hc)
		}
	}
	var tokStore *apptokens.Store
	if cfg.State != "" {
		tokStore = apptokens.NewStore(cfg.AppTokensFile())
	}
	return &Server{
		Config:    cfg,
		Helper:    hc,
		Registry:  reg,
		AppTokens: tokStore,
		Now:       time.Now,
	}
}

// Handler returns the root http.Handler wrapped with security headers and the
// fail-closed auth/web-interface gate.
func (s *Server) Handler() http.Handler {
	var proxy *httputil.ReverseProxy
	if s.PythonUpstream != nil {
		proxy = httputil.NewSingleHostReverseProxy(s.PythonUpstream)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/v1", s.handleV1Index)
	mux.HandleFunc("GET /api/stream", s.handleStream)
	mux.HandleFunc("GET /api/v1/ops/{opID}", s.handleV1GetOp(proxy))
	mux.HandleFunc("POST /api/v1/ops/{opID}", s.handleV1PostOp(proxy))
	if proxy != nil {
		mux.Handle("/", proxy)
	}

	return s.withSecurityHeaders(s.withGate(mux))
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path

		// Always public health check.
		if path == "/api/health" {
			next.ServeHTTP(w, r)
			return
		}

		// 4.1.0 web interface switch: when off, block browser HTML pages and sign-in forms.
		if !s.Config.WebInterfaceOn() && isBrowserPageBlocked(r) {
			http.Error(w, "The web interface is turned off on this server.", http.StatusForbidden)
			return
		}

		// Other public routes (JSON sign-in, invites, PC join, PWA metadata).
		if isPublicPath(path) {
			next.ServeHTTP(w, r)
			return
		}

		// Bearer app token: judged strictly by the token alone (never falls back to cookie).
		if present, raw := apptokens.ExtractBearerToken(r.Header.Get("Authorization")); present {
			if s.AppTokens == nil {
				writeAPIError(w, path, http.StatusUnauthorized, "unauthorized", "Sign in required.")
				return
			}
			tok := s.AppTokens.Verify(raw, r.RemoteAddr)
			if tok == nil {
				writeAPIError(w, path, http.StatusUnauthorized, "unauthorized", "Invalid or expired app token.")
				return
			}
			if !s.appTokenAllowed(r, tok) {
				writeAPIError(w, path, http.StatusForbidden, "forbidden", "This app token cannot use that endpoint.")
				return
			}
			ctx := context.WithValue(r.Context(), ctxAppToken, tok)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		// Development mode with auth explicitly disabled.
		if s.Config.Auth == "none" {
			next.ServeHTTP(w, r)
			return
		}

		// Session-based auth (fail closed when no SessionChecker is wired or no valid session).
		var sess *Session
		if s.Sessions != nil {
			sess = s.Sessions.SessionFromRequest(r)
		}
		if sess == nil {
			if strings.HasPrefix(path, "/api/") {
				writeAPIError(w, path, http.StatusUnauthorized, "unauthorized", "Sign in required.")
				return
			}
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}

		// CSRF enforcement for cookie-authenticated writes.
		if r.Method == http.MethodPost {
			provided := r.Header.Get("X-CSRF-Token")
			if !auth.VerifyCSRF(sess.CSRFToken, provided) {
				writeAPIError(w, path, http.StatusForbidden, "csrf_failed", "Missing or invalid CSRF token.")
				return
			}
		}

		ctx := context.WithValue(r.Context(), ctxSession, sess)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) appTokenAllowed(r *http.Request, tok *apptokens.Token) bool {
	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == "/api/stream":
		return true
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/api/v1/ops/"):
		opID := strings.TrimPrefix(path, "/api/v1/ops/")
		return apptokens.AllowedReadOps[opID]
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/api/v1/ops/"):
		opID := strings.TrimPrefix(path, "/api/v1/ops/")
		return apptokens.WriteScopeAllowed(tok, opID)
	default:
		return false
	}
}

func isPublicPath(path string) bool {
	switch path {
	case "/api/health", "/manifest.webmanifest", "/sw.js",
		"/login", "/login/2fa", "/setup", "/pc/join":
		return true
	}
	return strings.HasPrefix(path, "/login/passkey") || strings.HasPrefix(path, "/i/")
}

func isBrowserPageBlocked(r *http.Request) bool {
	path := r.URL.Path
	// APIs, stream, invites, PC join, and static assets stay reachable.
	if strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/i/") ||
		path == "/pc/join" || strings.HasPrefix(path, "/static/") ||
		path == "/manifest.webmanifest" || path == "/sw.js" {
		return false
	}
	// JSON sign-in from the Windows and Android apps stays open.
	if wantsJSON(r) && (path == "/login" || path == "/login/2fa" || strings.HasPrefix(path, "/login/passkey") || path == "/setup") {
		return false
	}
	return true
}

func wantsJSON(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")
}

func (s *Server) opCtx() core.OpContext {
	return core.OpContext{
		Config: s.Config,
		Helper: s.Helper,
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	res := core.HealthStatus(r.Context(), s.opCtx())
	now := s.Now
	if now == nil {
		now = time.Now
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"state":   res.State,
		"label":   res.Label,
		"detail":  res.Detail,
		"version": s.Config.Version,
		"time":    now().Unix(),
	})
}

func (s *Server) handleV1Index(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"result": map[string]any{
			"version":    apiV1Version,
			"operations": s.Registry.List(),
		},
	})
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	// Python opsdesk/web/blueprints/stream.py: app token only; 404 otherwise.
	tok, _ := r.Context().Value(ctxAppToken).(*apptokens.Token)
	if tok == nil {
		http.NotFound(w, r)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeAPIError(w, r.URL.Path, http.StatusInternalServerError, "stream_unsupported", "streaming is not supported")
		return
	}

	s.streamMu.Lock()
	if s.openStreams >= maxAppStreams {
		s.streamMu.Unlock()
		w.Header().Set("Retry-After", "30")
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "too many live streams open"})
		return
	}
	s.openStreams++
	s.streamMu.Unlock()
	defer func() {
		s.streamMu.Lock()
		s.openStreams--
		s.streamMu.Unlock()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")

	_, _ = io.WriteString(w, "retry: 5000\n\n")
	flusher.Flush()

	if r.URL.Query().Get("once") == "1" {
		s.writeStatusEvent(w, r)
		flusher.Flush()
		return
	}

	started := time.Now()
	lastBeat := started
	checkTick := time.NewTicker(streamCheck)
	defer checkTick.Stop()

	s.writeStatusEvent(w, r)
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case now := <-checkTick.C:
			if s.AppTokens != nil && !s.AppTokens.ValidHash(tok.Hash) {
				return
			}
			if now.Sub(started) > streamMaxLife {
				return
			}
			if now.Sub(lastBeat) >= streamHeartbeat {
				lastBeat = now
				if _, err := io.WriteString(w, "event: ping\ndata: {}\n\n"); err != nil {
					return
				}
				flusher.Flush()
			}
		}
	}
}

func (s *Server) writeStatusEvent(w io.Writer, r *http.Request) {
	health := core.HealthStatus(r.Context(), s.opCtx())
	payload, _ := json.Marshal(map[string]any{
		"health":  health,
		"version": s.Config.Version,
	})
	_, _ = io.WriteString(w, "event: status\ndata: "+string(payload)+"\n\n")
}

func (s *Server) handleV1GetOp(proxy *httputil.ReverseProxy) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		opID := r.PathValue("opID")
		spec, ok := s.Registry.Get(opID)
		if !ok {
			if proxy != nil {
				proxy.ServeHTTP(w, r)
				return
			}
			writeV1Error(w, http.StatusNotFound, "not_found", "unknown operation: "+opID)
			return
		}
		if spec.Mode != core.ModeRead {
			writeV1Error(w, http.StatusMethodNotAllowed, "method_not_allowed", opID+" requires POST")
			return
		}
		q := r.URL.Query()
		m := make(map[string]any, len(q))
		for k, vals := range q {
			if len(vals) == 1 {
				m[k] = vals[0]
			} else {
				m[k] = vals
			}
		}
		raw, err := json.Marshal(m)
		if err != nil {
			writeV1Error(w, http.StatusBadRequest, "bad_input", err.Error())
			return
		}
		s.execAndWrite(w, r, opID, raw)
	}
}

func (s *Server) handleV1PostOp(proxy *httputil.ReverseProxy) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		opID := r.PathValue("opID")
		if _, ok := s.Registry.Get(opID); !ok {
			if proxy != nil {
				proxy.ServeHTTP(w, r)
				return
			}
			writeV1Error(w, http.StatusNotFound, "not_found", "unknown operation: "+opID)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			writeV1Error(w, http.StatusBadRequest, "bad_input", err.Error())
			return
		}
		if strings.TrimSpace(string(raw)) == "" {
			raw = []byte(`{}`)
		}
		if !json.Valid(raw) {
			writeV1Error(w, http.StatusBadRequest, "bad_input", "body must be valid JSON")
			return
		}
		s.execAndWrite(w, r, opID, raw)
	}
}

func (s *Server) execAndWrite(w http.ResponseWriter, r *http.Request, opID string, raw json.RawMessage) {
	result, err := s.Registry.Execute(r.Context(), opID, s.opCtx(), raw)
	if err != nil {
		if opErr, ok := err.(*core.OpError); ok {
			status := opErr.Status
			if status == 0 {
				status = http.StatusBadRequest
			}
			writeV1Error(w, status, opErr.Code, opErr.Message)
			return
		}
		writeV1Error(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": result,
	})
}

func writeAPIError(w http.ResponseWriter, path string, status int, code, message string) {
	if strings.HasPrefix(path, "/api/v1/") || path == "/api/v1" {
		writeV1Error(w, status, code, message)
		return
	}
	writeJSON(w, status, map[string]string{"error": message})
}

func writeV1Error(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"ok": false,
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
