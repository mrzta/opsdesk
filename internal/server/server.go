// Package server exposes the Go HTTP API matching opsdesk/web/.
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/actionlog"
	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/clientmeta"
	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/history"
	"github.com/mrzta/opsdesk/internal/invites"
	"github.com/mrzta/opsdesk/internal/logs"
	"github.com/mrzta/opsdesk/internal/passkey"
	"github.com/mrzta/opsdesk/internal/proxy"
	"github.com/mrzta/opsdesk/internal/status"
	"github.com/mrzta/opsdesk/internal/updates"
)

const (
	apiV1Version       = 1
	streamHeartbeat    = 15 * time.Second
	streamCheck        = 5 * time.Second
	streamMaxLife      = 1800 * time.Second
	maxAppStreams      = 6
	maxAppStreamsEach  = 2
	defaultOpBodyLimit = 1024 * 1024
	logsSendBodyLimit  = 256*1024 + 64*1024
	backupBodyLimit    = core.BackupMost + 64*1024
	defaultFormLimit   = 16 * 1024
	webOffCommand      = "docker exec opsdesk opsdesk-vpn-passwd --web-on"
)

type ctxKey string

const (
	ctxAppToken  ctxKey = "app_token"
	ctxSession   ctxKey = "session"
	ctxRequestID ctxKey = "request_id"
	ctxClientIP  ctxKey = "client_ip"
)

// Session represents an authenticated browser or app session.
type Session struct {
	User      string
	CSRFToken string
}

// SessionChecker resolves an authenticated session (including CSRF token) from a request.
type SessionChecker interface {
	SessionFromRequest(r *http.Request) *Session
}

type streamSlot struct {
	owner  string
	cancel context.CancelFunc
}

// Server serves the migrated OpsDesk HTTP endpoints.
type Server struct {
	Config         config.Config
	Helper         helper.Client
	Status         *status.Service
	History        *history.Store
	Rates          *core.RateTracker
	Registry       *core.Registry
	AppTokens      *apptokens.Store
	ActionLog      *actionlog.Logger
	Accounts       *auth.AccountStore
	Auth           *auth.AuthService
	AuthSessions   *auth.SessionStore
	CookieCodec    *auth.CookieCodec
	Sessions       SessionChecker
	Limiter        *auth.RateLimiter
	AdminExists    func() bool
	TOTPEnabled    func() bool
	DeviceIP       func(ctx context.Context, device string) string
	StreamStatus   func(ctx context.Context, tok *apptokens.Token, ip string) map[string]any
	Now            func() time.Time
	PythonUpstream *url.URL

	// Overridable timings for tests.
	StreamCheckInterval time.Duration
	FailDelay           time.Duration

	Meta    *clientmeta.Store
	Invites *invites.Store
	cache   core.Cache

	challenges passkey.Challenges
	pcs        *core.PCStore
	providers  *core.Providers
	joins      *invites.RequestLimiter
	opens      *invites.RequestLimiter
	gzipped    sync.Map // static files, compressed

	Logs    *logs.Store
	updates *updates.Service

	streamMu sync.Mutex
	streams  []*streamSlot
}

// New constructs a Server with the real 4.1.0 operations currently ported to Go.
func New(cfg config.Config, hc helper.Client) *Server {
	reg := core.NewRegistry()
	core.RegisterHealth(reg)
	core.RegisterClients(reg)
	core.RegisterWebInterface(reg)
	core.RegisterSecurity(reg)
	core.RegisterDevices(reg)
	core.RegisterInvites(reg)
	core.RegisterPasskeys(reg)
	core.RegisterPCs(reg)
	core.RegisterLinks(reg)
	core.RegisterProviders(reg)
	core.RegisterAppStatus(reg)
	core.RegisterDNS(reg)
	core.RegisterDomains(reg)
	core.RegisterServer(reg)
	core.RegisterNetwork(reg)
	core.RegisterBackups(reg)
	core.RegisterUpdates(reg)
	core.RegisterLogs(reg)

	if hc != nil {
		if _, alreadyCached := hc.(*helper.CachedClient); !alreadyCached {
			hc = helper.NewCachedClient(hc)
		}
	}
	var tokStore *apptokens.Store
	var actLog *actionlog.Logger
	var accounts *auth.AccountStore
	var authSessions *auth.SessionStore
	var cookieCodec *auth.CookieCodec
	limiter := auth.NewRateLimiter(5, 300)
	if cfg.State != "" {
		tokStore = apptokens.NewStore(cfg.AppTokensFile())
		accounts = auth.NewAccountStore(cfg.AdminFile())
		authSessions = auth.NewSessionStore(cfg.SessionsFile)
		if key, err := auth.LoadOrCreateSecretKey(cfg.State); err == nil {
			cookieCodec = auth.NewCookieCodec(key)
		}
	}
	if cfg.ActionLog != "" {
		actLog = &actionlog.Logger{Path: cfg.ActionLog}
	}
	var histStore *history.Store
	if cfg.HistoryDB != "" {
		histStore = history.New(cfg.HistoryDB)
	}
	var authSvc *auth.AuthService
	if accounts != nil {
		authSvc = auth.NewAuthService(accounts, limiter, cfg.Auth != "none", authSessions)
	}
	return &Server{
		pcs:                 core.NewPCStore(cfg.Path("pc-vpn.json")),
		providers:           core.NewProviders(cfg.Path("vpn-providers.json"), cfg.State, cfg.Backend == "fake"),
		joins:               invites.NewRequestLimiter(30, 600),
		opens:               invites.NewRequestLimiter(30, 600),
		Meta:                clientmeta.NewStore(cfg.MetaFile(), hc),
		Invites:             &invites.Store{Path: cfg.InvitesFile()},
		Config:              cfg,
		Helper:              hc,
		Status:              status.New(hc),
		Logs:                &logs.Store{Path: cfg.LogsDB},
		updates:             updates.New(cfg),
		History:             histStore,
		Rates:               core.NewRateTracker(),
		Registry:            reg,
		AppTokens:           tokStore,
		ActionLog:           actLog,
		Accounts:            accounts,
		Auth:                authSvc,
		AuthSessions:        authSessions,
		CookieCodec:         cookieCodec,
		Limiter:             limiter,
		Now:                 time.Now,
		StreamCheckInterval: streamCheck,
	}
}

// Handler returns the root http.Handler wrapped with request-id/timing,
// security headers, Bearer/session/CSRF gate, and web-interface switch.
func (s *Server) Handler() http.Handler {
	var rp *httputil.ReverseProxy
	if s.PythonUpstream != nil {
		rp = httputil.NewSingleHostReverseProxy(s.PythonUpstream)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/v1", s.handleV1Index)
	mux.HandleFunc("GET /api/v1/session", s.handleV1Session)
	mux.HandleFunc("GET /api/stream", s.handleStream)
	mux.HandleFunc("GET /api/v1/ops/{opID}", s.handleV1GetOp(rp))
	mux.HandleFunc("POST /api/v1/ops/{opID}", s.handleV1PostOp(rp))
	mux.HandleFunc("GET /api/v1/device", s.handleDevice)
	mux.HandleFunc("POST /api/v1/device/exit", s.handleDeviceExit)
	mux.HandleFunc("GET /setup", s.handleFirstRun)
	mux.HandleFunc("POST /setup", s.handleFirstRun)
	mux.HandleFunc("GET /login", s.handleLogin)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("GET /login/2fa", s.handleLogin2FA)
	mux.HandleFunc("POST /login/2fa", s.handleLogin2FA)
	mux.HandleFunc("POST /login/passkey/options", s.handlePasskeyOptions)
	mux.HandleFunc("POST /login/passkey", s.handlePasskeyLogin)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("POST /pc/join", s.handlePCJoin)
	mux.HandleFunc("GET /api/agent/vpn/settings", s.pcRoute(pcSettings))
	mux.HandleFunc("POST /api/agent/vpn/prepare", s.pcRoute(pcPrepare))
	mux.HandleFunc("POST /api/agent/vpn/confirm", s.pcRoute(pcConfirm))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { redirect(w, "/app", http.StatusFound) })
	mux.HandleFunc("GET /app", s.handleApp)
	mux.HandleFunc("GET /app/", s.handleApp)
	mux.HandleFunc("GET /static/", s.handleStatic)
	mux.HandleFunc("GET /manifest.webmanifest", s.handleManifest)
	mux.HandleFunc("GET /i/{token}", s.handleInvitePage)
	mux.HandleFunc("POST /i/{token}/open", s.handleInviteOpen)
	mux.HandleFunc("GET /i/{token}/qr.svg", s.handleInviteQR)
	mux.HandleFunc("GET /i/{token}/download", s.handleInviteDownload)
	mux.HandleFunc("GET /api/v1/files/backup", s.handleBackup)
	mux.HandleFunc("POST /api/v1/files/backup", s.handleBackupUpload)
	mux.HandleFunc("GET /api/v1/files/clients/{name}/qr.svg", s.handleClientQR)
	mux.HandleFunc("GET /api/v1/files/clients/{name}/config", s.handleClientConfig)
	if rp != nil {
		mux.Handle("/", rp)
	} else {
		mux.HandleFunc("/", s.noRoute(mux))
	}

	exact := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Go's router would send whoever asks for /static/../x to /x.
		if at := path.Clean(r.URL.Path); at != r.URL.Path && at+"/" != r.URL.Path {
			s.httpError(w, r.URL.Path, http.StatusNotFound, "")
			return
		}
		mux.ServeHTTP(w, r)
	})
	return s.withRequestMeta(s.withSecurityHeaders(s.withFreshReads(s.withGate(exact))))
}

func (s *Server) withRequestMeta(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		var idBuf [8]byte
		_, _ = rand.Read(idBuf[:])
		rid := hex.EncodeToString(idBuf[:])
		ip := proxy.ClientIP(r, s.Config.TrustedProxies)

		w.Header().Set("X-Request-Id", rid)
		ctx := context.WithValue(r.Context(), ctxRequestID, rid)
		ctx = context.WithValue(ctx, ctxClientIP, ip)

		sw := &timingResponseWriter{ResponseWriter: w, started: started}
		next.ServeHTTP(sw, r.WithContext(ctx))
		if !sw.wroteHeader {
			sw.setTiming()
		}
	})
}

type timingResponseWriter struct {
	http.ResponseWriter
	started     time.Time
	wroteHeader bool
}

func (w *timingResponseWriter) setTiming() {
	ms := float64(time.Since(w.started).Microseconds()) / 1000.0
	w.Header().Set("Server-Timing", fmt.Sprintf("app;dur=%.1f", ms))
}

func (w *timingResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.setTiming()
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *timingResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.setTiming()
		w.wroteHeader = true
	}
	return w.ResponseWriter.Write(p)
}

func (w *timingResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'")
		if !hostIsIP(proxy.ClientHost(r, s.Config.TrustedProxies)) {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Cache-Control", "no-store")
		if strings.HasPrefix(r.URL.Path, "/i/") {
			h.Set("X-Robots-Tag", "noindex, nofollow")
		}
		next.ServeHTTP(w, r)
	})
}

func hostIsIP(host string) bool {
	stripped := proxy.StripPort(host)
	_, err := netip.ParseAddr(stripped)
	return err == nil
}

func (s *Server) withGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		ip, _ := r.Context().Value(ctxClientIP).(string)

		// A sign-in lasts twelve hours from the last request, not from the start.
		if s.CookieCodec != nil {
			if sd := s.CookieCodec.ReadRequest(r); sd.Permanent {
				s.CookieCodec.WriteCookie(w, sd)
			}
		}
		if target := s.canonicalTarget(r); target != "" {
			redirect(w, target, http.StatusPermanentRedirect)
			return
		}

		// 1. Bearer app tokens are judged FIRST (before public paths and cookies).
		if present, raw := apptokens.ExtractBearerToken(r.Header.Get("Authorization")); present {
			key := "app:" + ip
			if s.Limiter != nil {
				if wait := s.Limiter.RetryAfter(key); wait > 0 {
					w.Header().Set("Retry-After", strconv.Itoa(wait))
					writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many attempts"})
					return
				}
			}
			var tok *apptokens.Token
			if s.AppTokens != nil && s.adminExists() {
				tok = s.AppTokens.Verify(raw, ip)
			}
			if tok == nil {
				if s.Limiter != nil {
					s.Limiter.RecordFail(key)
				}
				if s.ActionLog != nil {
					user := "-"
					if s.Config.Auth == "none" {
						user = "internal"
					}
					s.ActionLog.Record("app_token", user, ip, "", "failed")
				}
				w.Header().Set("Vary", "Cookie")
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or expired token"})
				return
			}
			if s.Limiter != nil {
				s.Limiter.Reset(key)
			}
			scope := tok.Scope
			if scope == "" {
				scope = "look"
			}
			// Match Python auth.py:134: /api/agent/* is checked BEFORE manage+2FA 401
			// and returns 403 "This token cannot manage a PC." on refusal.
			if strings.HasPrefix(path, "/api/agent/") {
				if scope != "manage" || !s.totpEnabled() {
					writeV1Error(w, http.StatusForbidden, "forbidden", "This token cannot manage a PC.")
					return
				}
				if path != "/api/agent/vpn/confirm" && !s.fromTokenDevice(r.Context(), tok, ip) {
					writeV1Error(w, http.StatusForbidden, "forbidden", "This token cannot manage a PC.")
					return
				}
				ctx := context.WithValue(r.Context(), ctxAppToken, tok)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			// Manage tokens on non-agent routes require 2FA to remain enabled.
			if scope == "manage" && !s.totpEnabled() {
				if s.ActionLog != nil {
					user := "-"
					if s.Config.Auth == "none" {
						user = "internal"
					}
					s.ActionLog.Record("app_token", user, ip, "", "manage disabled")
				}
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or expired token"})
				return
			}
			if refusal := s.appTokenRefused(r, tok, ip); refusal != "" {
				writeV1Error(w, http.StatusForbidden, "forbidden", refusal)
				return
			}
			ctx := context.WithValue(r.Context(), ctxAppToken, tok)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		// 2. CSRF is checked FIRST on mutating non-Bearer requests (even when auth=none),
		// except /pc/join which is gated by a single-use code.
		var sess *Session
		var cookieSD auth.SessionData
		if s.Sessions != nil {
			sess = s.Sessions.SessionFromRequest(r)
		} else {
			cookieSD = s.readCookieSession(r)
			if s.Auth != nil && s.Auth.IsLoggedIn(cookieSD.User, cookieSD.FP, cookieSD.SID, ip) {
				sess = &Session{User: cookieSD.User, CSRFToken: cookieSD.CSRF}
			}
		}
		if isMutatingMethod(r.Method) && path != "/pc/join" && path != "/api/v1/device/exit" {
			sent := csrfFromRequest(w, r)
			expected := ""
			if sess != nil && sess.CSRFToken != "" {
				expected = sess.CSRFToken
			} else if cookieSD.CSRF != "" {
				expected = cookieSD.CSRF
			}
			if !auth.VerifyCSRF(expected, sent) {
				w.Header().Set("Vary", "Cookie")
				if path == "/login" && r.Method == http.MethodPost {
					cookieSD.CSRF = ""
					s.renderLoginPage(w, r, http.StatusBadRequest, &cookieSD,
						"This page was open for too long. Enter your password again.", true)
					return
				}
				s.httpError(w, path, http.StatusBadRequest, "CSRF token missing or invalid")
				return
			}
		}

		// Always public health check (Python touches session for Vary: Cookie).
		if path == "/api/health" {
			w.Header().Set("Vary", "Cookie")
			next.ServeHTTP(w, r)
			return
		}

		// 3. Public paths (including /static/*).
		if isPublicPath(path) {
			if !s.Config.WebInterfaceOn() && isWebInterfaceBlocked(r) {
				s.renderWebOff(w)
				return
			}
			if strings.HasPrefix(path, "/i/") || strings.HasPrefix(path, "/login") || path == "/pc/join" { // the session counts there
				w.Header().Set("Vary", "Cookie")
			}
			next.ServeHTTP(w, r)
			return
		}

		// 4. Dev mode with auth explicitly disabled.
		if s.Config.Auth != "none" {
			// First run: nothing works until admin.json exists (matching auth.py:206).
			// Python does NOT emit Vary: Cookie here because session was not read.
			if !s.adminExists() {
				if strings.HasPrefix(path, "/api/") {
					writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "no admin account yet"})
					return
				}
				redirect(w, "/setup", http.StatusFound)
				return
			}
			// 5. Require authenticated session BEFORE web_interface_switch (matching Python).
			w.Header().Set("Vary", "Cookie")
			if sess == nil {
				if strings.HasPrefix(path, "/api/") {
					writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "login required"})
					return
				}
				if r.Method == http.MethodGet && strings.HasPrefix(path, "/app/") {
					target := r.URL.RequestURI()
					if len(target) > 500 {
						target = target[:500]
					}
					if s.CookieCodec != nil {
						sd := s.readCookieSession(r)
						sd.TwoFANext = target
						s.CookieCodec.WriteCookie(w, sd)
					}
				}
				redirect(w, "/login", http.StatusFound)
				return
			}
			ctx := context.WithValue(r.Context(), ctxSession, sess)
			r = r.WithContext(ctx)
		} else {
			w.Header().Set("Vary", "Cookie")
		}

		// 6. 4.1.0 web interface switch: blocks browser HTML pages, /static/app/*,
		// /static/login.js, and /manifest.webmanifest for authenticated or auth=none visitors.
		if !s.Config.WebInterfaceOn() && isWebInterfaceBlocked(r) {
			s.renderWebOff(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// withFreshReads forgets what was read before a change, before the answer goes out.
func (s *Server) withFreshReads(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path == "/api/v1/ops/client.report_error" || r.URL.Path == "/api/v1/ops/logs.send" {
			next.ServeHTTP(w, r)
			return
		}
		dw := &dropBeforeWriteWriter{ResponseWriter: w, drop: s.dropCaches}
		next.ServeHTTP(dw, r)
		dw.ensureDropped()
	})
}

type dropBeforeWriteWriter struct {
	http.ResponseWriter
	drop    func()
	dropped bool
}

func (w *dropBeforeWriteWriter) ensureDropped() {
	if !w.dropped {
		w.dropped = true
		if w.drop != nil {
			w.drop()
		}
	}
}

func (w *dropBeforeWriteWriter) WriteHeader(code int) {
	w.ensureDropped()
	w.ResponseWriter.WriteHeader(code)
}

func (w *dropBeforeWriteWriter) Write(p []byte) (int, error) {
	w.ensureDropped()
	return w.ResponseWriter.Write(p)
}

func (w *dropBeforeWriteWriter) Flush() {
	w.ensureDropped()
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) dropCaches() {
	if s.Status != nil {
		s.Status.Drop()
	}
	if cc, ok := s.Helper.(*helper.CachedClient); ok {
		cc.Invalidate("")
	}
}

func bodyLimitForPath(path string) int64 {
	switch {
	case path == "/api/v1/files/backup":
		return backupBodyLimit
	case path == "/api/v1/ops/logs.send":
		return logsSendBodyLimit
	case strings.HasPrefix(path, "/api/v1/ops/"):
		return defaultOpBodyLimit
	default:
		return defaultFormLimit
	}
}

func (s *Server) adminExists() bool {
	if s.AdminExists != nil {
		return s.AdminExists()
	}
	if s.Config.State == "" {
		return false
	}
	_, err := os.Stat(s.Config.AdminFile())
	return err == nil
}

func (s *Server) totpEnabled() bool {
	if s.TOTPEnabled != nil {
		return s.TOTPEnabled()
	}
	if s.Accounts != nil {
		return s.Accounts.TOTPEnabled()
	}
	return false
}

func (s *Server) fromTokenDevice(ctx context.Context, tok *apptokens.Token, ip string) bool {
	if tok == nil || tok.Device == "" || ip == "" {
		return false
	}
	if s.DeviceIP != nil {
		return s.DeviceIP(ctx, tok.Device) == ip
	}
	if s.Status == nil {
		return false
	}
	client, err := s.Status.FindClient(ctx, tok.Device)
	if err != nil || client == nil {
		return false
	}
	clientIP, _ := client["ip"].(string)
	return clientIP == ip
}

// appTokenRefused is why an app token may not make this request, or "".
func (s *Server) appTokenRefused(r *http.Request, tok *apptokens.Token, ip string) string {
	path := r.URL.Path
	op, isOp := strings.CutPrefix(path, "/api/v1/ops/")
	switch {
	case r.Method == http.MethodGet && (path == "/api/stream" || isOp && apptokens.AllowedReadOps[op]):
		return ""
	case r.Method == http.MethodPost && op == "logs.send":
		if !apptokens.WriteScopeAllowed(tok, op) {
			return "This app token cannot send logs."
		}
		return ""
	case r.Method == http.MethodPost && op == "app.set_exit":
		if !apptokens.WriteScopeAllowed(tok, op) {
			return "This app token cannot set an exit node."
		}
		if !s.fromTokenDevice(r.Context(), tok, ip) {
			return "This app token is not from its own device."
		}
		return ""
	case isMutatingMethod(r.Method):
		return "This app token cannot change anything."
	}
	return "This app token cannot access that."
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func csrfFromRequest(w http.ResponseWriter, r *http.Request) string {
	// Python opsdesk/web/security.py: check form field `csrf` first, then `X-CSRF-Token` header.
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	limit := bodyLimitForPath(r.URL.Path)
	if strings.HasPrefix(ct, "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		if err := r.ParseMultipartForm(limit); err == nil { // in memory: the container's /tmp is small
			if v := r.MultipartForm.Value["csrf"]; len(v) > 0 && v[0] != "" {
				return v[0]
			}
		}
	} else if strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		if err := r.ParseForm(); err == nil {
			if v := r.PostForm.Get("csrf"); v != "" {
				return v
			}
		}
	}
	return r.Header.Get("X-CSRF-Token")
}

func isPublicPath(path string) bool {
	switch path {
	case "/api/health", "/manifest.webmanifest", "/sw.js",
		"/login", "/login/2fa", "/setup", "/pc/join", "/api/v1/device", "/api/v1/device/exit":
		return true
	}
	return strings.HasPrefix(path, "/static/") ||
		strings.HasPrefix(path, "/login/passkey") ||
		strings.HasPrefix(path, "/i/")
}

// isWebInterfaceBlocked mirrors _web_page() in opsdesk/web/blueprints/auth.py.
// Only blocks: /, /app, /app/*, /manifest.webmanifest, /static/app/*, /static/login.js,
// and non-JSON GET/POST to /login, /login/2fa, /setup.
// Never blocks /login/passkey, /login/passkey/options, or /logout.
func isWebInterfaceBlocked(r *http.Request) bool {
	path := r.URL.Path
	if strings.HasPrefix(path, "/static/") {
		rel := strings.TrimPrefix(path, "/static/")
		return strings.HasPrefix(rel, "app/") || rel == "login.js"
	}
	switch path {
	case "/", "/app", "/manifest.webmanifest":
		return true
	case "/login", "/login/2fa", "/setup":
		return !wantsExactJSON(r)
	}
	return strings.HasPrefix(path, "/app/")
}

// wantsExactJSON matches Python _wants_data(): Accept == "application/json".
func wantsExactJSON(r *http.Request) bool {
	return r.Header.Get("Accept") == "application/json"
}

func (s *Server) opCtx(r *http.Request) core.OpContext {
	var snapFn func(context.Context) (map[string]any, error)
	var sinceFn func(context.Context) int64
	var findFn func(context.Context, string) (map[string]any, error)
	if s.Status != nil {
		snapFn = s.Status.Snapshot
		sinceFn = s.Status.InterfaceSince
		findFn = s.Status.FindClient
	}
	var ip, callerUser, sid string
	var tok *apptokens.Token
	if r != nil {
		ip, _ = r.Context().Value(ctxClientIP).(string)
		if sess, ok := r.Context().Value(ctxSession).(*Session); ok && sess != nil {
			callerUser = sess.User
		}
		tok, _ = r.Context().Value(ctxAppToken).(*apptokens.Token)
		if tok != nil {
			callerUser = "app:" + tok.Name
		} else if s.CookieCodec != nil {
			sd := s.readCookieSession(r)
			sid = sd.SID
			if callerUser == "" { // signed in, on a page that asks nobody to be
				callerUser = sd.User
			}
		}
	}
	var nowFn func() float64
	if s.Now != nil {
		nowFn = func() float64 { return float64(s.Now().UnixNano()) / 1e9 }
	}
	return core.OpContext{
		Config:         s.Config,
		Helper:         s.Helper,
		Snapshot:       snapFn,
		InterfaceSince: sinceFn,
		FindClient:     findFn,
		History:        s.History,
		Rates:          s.Rates,
		Accounts:       s.Accounts,
		Auth:           s.Auth,
		Sessions:       s.AuthSessions,
		AppTokens:      s.AppTokens,
		ActionLog:      s.ActionLog,
		Meta:           s.Meta,
		Invites:        s.Invites,
		Cache:          &s.cache,
		DropState:      s.dropCaches,
		Canonical:      s.canonicalURL,
		Challenges:     &s.challenges,
		PCs:            s.pcs,
		Providers:      s.providers,
		Status:         s.Status,
		Logs:           s.Logs,
		Updates:        s.updates,
		AppToken:       tok,
		CallerIP:       ip,
		CallerUser:     callerUser,
		SessionID:      sid,
		Now:            nowFn,
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	res := core.HealthStatus(r.Context(), s.opCtx(r))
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
			"operations": s.Registry.Public(),
		},
	})
}

func (s *Server) openStreamSlot(owner string, cancel context.CancelFunc) *streamSlot {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()

	var mine []*streamSlot
	for _, sl := range s.streams {
		if sl.owner == owner {
			mine = append(mine, sl)
		}
	}
	if len(mine) >= maxAppStreamsEach {
		oldest := mine[0]
		oldest.cancel()
		kept := s.streams[:0]
		for _, sl := range s.streams {
			if sl != oldest {
				kept = append(kept, sl)
			}
		}
		s.streams = kept
	}
	if len(s.streams) >= maxAppStreams {
		return nil
	}
	slot := &streamSlot{owner: owner, cancel: cancel}
	s.streams = append(s.streams, slot)
	return slot
}

func (s *Server) closeStreamSlot(slot *streamSlot) {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	kept := s.streams[:0]
	for _, sl := range s.streams {
		if sl != slot {
			kept = append(kept, sl)
		}
	}
	s.streams = kept
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	tok, _ := r.Context().Value(ctxAppToken).(*apptokens.Token)
	if tok == nil {
		http.NotFound(w, r)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming is not supported"})
		return
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	slot := s.openStreamSlot(tok.Hash, cancel)
	if slot == nil {
		w.Header().Set("Retry-After", "30")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "too many live streams open"})
		return
	}
	defer s.closeStreamSlot(slot)

	ip, _ := r.Context().Value(ctxClientIP).(string)
	interval := s.StreamCheckInterval
	if interval <= 0 {
		interval = streamCheck
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")

	_, _ = io.WriteString(w, "retry: 5000\n\n")
	flusher.Flush()

	started := time.Now()
	lastBeat := started
	var lastJSON []byte

	emitStatus := func() bool {
		if s.AppTokens != nil && !s.AppTokens.ValidHash(tok.Hash) {
			return false
		}
		if (tok.Scope == "manage") && !s.totpEnabled() {
			return false
		}
		status := s.currentStatusPayload(ctx, tok, ip)
		data, err := json.Marshal(status)
		if err != nil {
			return true
		}
		if !bytes.Equal(data, lastJSON) {
			lastJSON = data
			if _, err := io.WriteString(w, "event: status\ndata: "+string(data)+"\n\n"); err != nil {
				return false
			}
			flusher.Flush()
		}
		return true
	}

	if !emitStatus() {
		return
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if now.Sub(started) > streamMaxLife {
				return
			}
			if !emitStatus() {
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

func (s *Server) currentStatusPayload(ctx context.Context, tok *apptokens.Token, ip string) map[string]any {
	if s.StreamStatus != nil {
		return s.StreamStatus(ctx, tok, ip)
	}
	op := s.opCtx(nil)
	op.AppToken, op.CallerIP = tok, ip
	return core.AppStatus(ctx, op, false)
}

func (s *Server) handleV1GetOp(rp *httputil.ReverseProxy) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		opID := r.PathValue("opID")
		spec, ok := s.Registry.Get(opID)
		if !ok || spec.Private {
			if rp != nil {
				rp.ServeHTTP(w, r)
				return
			}
			writeV1Error(w, http.StatusNotFound, "not_found", "No such operation.")
			return
		}
		if spec.Mode != core.ModeRead {
			writeV1Error(w, http.StatusMethodNotAllowed, "method_not_allowed", "This operation changes something: use POST.")
			return
		}
		s.execAndWrite(w, r, spec, core.QueryData(r.URL.Query()), true)
	}
}

func (s *Server) handleV1PostOp(rp *httputil.ReverseProxy) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		opID := r.PathValue("opID")
		spec, ok := s.Registry.Get(opID)
		if !ok || spec.Private {
			if rp != nil {
				rp.ServeHTTP(w, r)
				return
			}
			writeV1Error(w, http.StatusNotFound, "not_found", "No such operation.")
			return
		}
		limit := bodyLimitForPath(r.URL.Path)
		raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
		if err != nil {
			writeV1Error(w, http.StatusBadRequest, "bad_input", err.Error())
			return
		}
		if int64(len(raw)) > limit {
			writeV1Error(w, http.StatusRequestEntityTooLarge, "request_entity_too_large", "Request body too large.")
			return
		}
		data, err := core.DecodeBody(raw)
		if err != nil {
			writeV1Error(w, http.StatusBadRequest, "invalid_input", err.Error())
			return
		}
		s.execAndWrite(w, r, spec, data, false)
	}
}

func (s *Server) execAndWrite(w http.ResponseWriter, r *http.Request, spec core.Spec, data map[string]any, fromQuery bool) {
	var result any
	raw, err := core.BuildInput(spec, data, fromQuery)
	if err == nil {
		result, err = s.Registry.Execute(r.Context(), spec.ID, s.opCtx(r), raw)
	}
	if err != nil {
		if opErr, ok := err.(*core.OpError); ok {
			status := opErr.Status
			if status == 0 {
				status = http.StatusBadRequest
			}
			writeV1Error(w, status, opErr.Code, opErr.Message)
			return
		}
		writeV1Error(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": result,
	})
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
	data, err := json.Marshal(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	data = append(data, '\n')
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
