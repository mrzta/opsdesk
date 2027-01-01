// Package server is OpsDesk over HTTPS: who gets in, the operations of core as /api/v1, and the few pages that need no
// sign-in or make one.
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/proxy"
)

const (
	apiV1Version      = 1
	streamHeartbeat   = 15 * time.Second
	streamCheck       = 5 * time.Second
	streamMaxLife     = 30 * time.Minute
	maxAppStreams     = 6
	maxAppStreamsEach = 2

	opBodyLimit      = 1024 * 1024
	backupBodyLimit  = core.BackupMost + 64*1024
	defaultFormLimit = 16 * 1024
)

type ctxKey string

const (
	ctxAppToken  ctxKey = "app_token"
	ctxRequestID ctxKey = "request_id"
	ctxClientIP  ctxKey = "client_ip"
)

func clientIP(r *http.Request) string {
	ip, _ := r.Context().Value(ctxClientIP).(string)
	return ip
}

func appToken(r *http.Request) *apptokens.Token {
	t, _ := r.Context().Value(ctxAppToken).(*apptokens.Token)
	return t
}

// Server answers the requests.
type Server struct {
	core.OpContext // as it is when nobody asks
	Registry       *core.Registry
	CookieCodec    *auth.CookieCodec

	joins, opens *auth.RequestLimiter
	hellos       *auth.RequestLimiter
	passkeys     *auth.RequestLimiter // that somebody begins to use
	guesses      auth.Tally           // wrong passwords of the admin
	codes        auth.Tally           // wrong second factors, after the right password
	passwordOnly bool                 // only for tests: what is behind the gate, without a second factor
	gzipped      sync.Map             // static files, compressed

	streamMu sync.Mutex
	streams  []*stream
}

// New opens everything in the state folder.
func New(cfg config.Config, hc helper.Caller) *Server {
	s := &Server{
		OpContext: core.NewOpContext(cfg, hc), Registry: core.NewRegistry(), CookieCodec: auth.NewCookieCodec(cfg.State),
		joins: auth.NewRequestLimiter(30, 10*time.Minute), opens: auth.NewRequestLimiter(30, 10*time.Minute),
		hellos:   auth.NewRequestLimiter(30, 10*time.Minute),
		passkeys: auth.NewRequestLimiter(30, 10*time.Minute),
		guesses:  auth.Tally{Most: 20}, codes: auth.Tally{Most: 5},
	}
	return s
}

// Handler is every route, behind the checks of who asks.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for route, handle := range map[string]http.HandlerFunc{
		"GET /api/health":                         s.handleHealth,
		"GET /api/v1":                             s.handleV1Index,
		"GET /api/v1/session":                     s.handleV1Session,
		"GET /api/stream":                         s.handleStream,
		"GET /api/v1/ops/{opID}":                  s.handleOp,
		"POST /api/v1/ops/logs.send":              s.handleOldLogs,
		"POST /api/v1/ops/{opID}":                 s.handleOp,
		"GET /api/v1/device":                      s.handleDevice,
		"POST /api/v1/device/exit":                s.handleDeviceExit,
		"POST /api/v1/device/lan":                 s.handleDeviceLAN,
		"POST /api/v1/device/direct":              s.handleDeviceDirect,
		"GET /setup":                              s.handleFirstRun,
		"POST /setup":                             s.handleFirstRun,
		"GET /login":                              s.handleLogin,
		"POST /login":                             s.handleLogin,
		"GET /login/2fa":                          s.handleLogin2FA,
		"POST /login/2fa":                         s.handleLogin2FA,
		"POST /login/passkey/options":             s.handlePasskeyOptions,
		"POST /login/passkey":                     s.handlePasskeyLogin,
		"POST /logout":                            s.handleLogout,
		"POST /pc/join":                           s.handlePCJoin,
		"POST /api/v1/people/hello":               s.handlePersonHello,
		"POST /api/v1/people/login":               s.handlePersonLogin,
		"POST /api/v1/people/join":                s.handlePersonJoin,
		"GET /api/agent/vpn/settings":             s.pcRoute(pcSettings),
		"POST /api/agent/vpn/prepare":             s.pcRoute(pcPrepare),
		"POST /api/agent/vpn/confirm":             s.pcRoute(pcConfirm),
		"GET /{$}":                                func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/app", http.StatusFound) },
		"GET /app":                                s.handleApp,
		"GET /app/":                               s.handleApp,
		"GET /static/":                            s.handleStatic,
		"GET /manifest.webmanifest":               s.handleManifest,
		"GET /i/{token}":                          s.handleInvitePage,
		"POST /i/{token}/open":                    s.handleInviteOpen,
		"GET /i/{token}/qr.svg":                   s.handleInviteQR,
		"GET /i/{token}/download":                 s.handleInviteDownload,
		"GET /api/v1/files/backup":                s.handleBackup,
		"POST /api/v1/files/backup":               s.handleBackupUpload,
		"POST /api/v1/files/backup/locked":        s.handleLockedBackup,
		"GET /api/v1/files/clients/{name}/qr.svg": s.handleClientQR,
		"GET /api/v1/files/clients/{name}/config": s.handleClientConfig,
		"/": s.noRoute(mux),
	} {
		mux.HandleFunc(route, handle)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := make([]byte, 8)
		_, _ = rand.Read(id)
		w.Header().Set("X-Request-Id", hex.EncodeToString(id))
		ctx := r.Context()
		if r.Method == http.MethodPost { // a change is not left half done when whoever asked for it hangs up
			ctx = context.WithoutCancel(ctx)
		}
		ctx = context.WithValue(ctx, ctxRequestID, hex.EncodeToString(id))
		r = r.WithContext(context.WithValue(ctx, ctxClientIP, proxy.ClientIP(r, s.Config.TrustedProxies)))
		out := &answer{ResponseWriter: w, started: time.Now()}
		s.securityHeaders(w, r)
		in := &body{ReadCloser: r.Body, conn: http.NewResponseController(w)}
		if r.ContentLength != 0 {
			_ = in.conn.SetReadDeadline(time.Now().Add(bodyWait)) // a test may have no connection
		}
		r.Body = http.MaxBytesReader(w, in, defaultFormLimit)
		r, ok := s.gate(out, r)
		if ok && !isPublicPath(r.URL.Path) { // from here on it is known who asks
			in.patient = true
			r.Body = http.MaxBytesReader(w, in, bodyLimit(r.URL.Path))
			if r.Method == http.MethodPost && r.URL.Path != "/api/v1/ops/client.report_error" && r.URL.Path != "/api/v1/ops/logs.send" {
				out.fresh = s.Fresh
			}
		}
		// Go's router would send whoever asks for /static/../x to /x.
		at := path.Clean(r.URL.Path)
		if ok && (at == r.URL.Path || at+"/" == r.URL.Path) {
			mux.ServeHTTP(out, r)
		} else if ok {
			s.httpError(out, r.URL.Path, http.StatusNotFound, "")
		}
		out.begin()
	})
}

var bodyWait = 15 * time.Second // a test waits less

// body is what a request sends. A stranger has a little time for all of it; whoever is known has that for each piece,
// so that a backup may come in slowly.
type body struct {
	io.ReadCloser
	conn    *http.ResponseController
	patient bool
}

func (b *body) Read(p []byte) (int, error) {
	if b.patient {
		_ = b.conn.SetReadDeadline(time.Now().Add(bodyWait))
	}
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF { // the connection itself goes on, or an answer that takes long would be cut off
		_ = b.conn.SetReadDeadline(time.Time{})
	}
	return n, err
}

// answer does two things when an answer begins: it says how long that took, and forgets what was read before a change.
type answer struct {
	http.ResponseWriter
	started time.Time
	fresh   func()
	begun   bool
}

func (w *answer) begin() {
	if w.begun {
		return
	}
	w.begun = true
	if w.fresh != nil {
		w.fresh()
	}
	w.Header().Set("Server-Timing", fmt.Sprintf("app;dur=%.1f", float64(time.Since(w.started).Microseconds())/1000))
}

func (w *answer) WriteHeader(code int) { w.begin(); w.ResponseWriter.WriteHeader(code) }

func (w *answer) Write(p []byte) (int, error) { w.begin(); return w.ResponseWriter.Write(p) }

func (w *answer) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// canonicalTarget is where a visit by bare IP has to go instead, or "": the address that the owner set. Devices keep
// using the VPN address, where they know the certificate.
func (s *Server) canonicalTarget(r *http.Request) string {
	if name := s.toName(r); name != "" {
		return name + r.URL.RequestURI()
	}
	at := r.URL.Path
	if s.Config.CanonicalURL == "" || at == "/api/health" || strings.HasPrefix(at, "/pc/") || strings.HasPrefix(at, "/api/v1/device") ||
		!isIPHost(proxy.StripPort(proxy.ClientHost(r, s.Config.TrustedProxies))) {
		return ""
	}
	if _, bearer := apptokens.Bearer(r.Header.Get("Authorization")); bearer && (strings.HasPrefix(at, "/api/agent/") || slices.Contains([]string{
		"/api/stream", "/api/v1/ops/app.status", "/api/v1/ops/app.set_exit", "/api/v1/ops/logs.send"}, at)) {
		return ""
	}
	return s.Config.CanonicalURL + r.URL.RequestURI()
}

// toName is the address with the name that has a certificate, when a browser should ask for this page there, or "". At home the name may lead to a router
// that does not send it back in, so only who comes from the internet has to: that is where the authority saw it work. The apps stay where they are: they know
// the other certificate, and look at the page of an invitation too, but without what every browser says when somebody opens a page.
func (s *Server) toName(r *http.Request) string {
	there := s.Domain.Leads()
	name, isNamed := strings.CutPrefix(there, "https://")
	host := strings.TrimSuffix(strings.ToLower(proxy.ClientHost(r, s.Config.TrustedProxies)), ":443")
	if !isNamed || host == name || !isIPHost(proxy.StripPort(host)) && proxy.StripPort(host) != name || r.Method != http.MethodGet && r.Method != http.MethodHead {
		return ""
	}
	from, err := netip.ParseAddr(clientIP(r))
	if _, app := apptokens.Bearer(r.Header.Get("Authorization")); err != nil || app || wantsJSON(r) || !onTheInternet(from.Unmap()) {
		return ""
	}
	if isWebPage(r) || strings.HasPrefix(r.URL.Path, "/i/") && r.Header.Get("Sec-Fetch-Mode") == "navigate" {
		return there
	}
	return ""
}

var shared = netip.MustParsePrefix("100.64.0.0/10") // behind the router of a provider

func onTheInternet(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !shared.Contains(a)
}

func (s *Server) securityHeaders(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'")
	if !isIPHost(proxy.StripPort(proxy.ClientHost(r, s.Config.TrustedProxies))) {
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
}

func isIPHost(host string) bool {
	_, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(host), "[]"))
	return err == nil
}

// gate lets a request through, with who asks in its context, or answers it.
func (s *Server) gate(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	path, ip := r.URL.Path, clientIP(r)
	sd := s.CookieCodec.ReadRequest(r)
	if sd.Permanent { // a sign-in lasts twelve hours from the last request, not from the start
		s.CookieCodec.WriteCookie(w, sd)
	}
	if s.Config.InsideOnly() && isAdminPath(r) && s.inside(r) == "" {
		s.refuseOutside(w, r)
		return r, false
	}
	if target := s.canonicalTarget(r); target != "" && s.inside(r) == "" { // the name leads to the address outside the VPN
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
		return r, false
	}
	// An app's token comes first: such a request never falls back on a cookie.
	if token, ok := apptokens.Bearer(r.Header.Get("Authorization")); ok {
		return s.tokenGate(w, r, token)
	}
	signedIn := s.Auth.IsLoggedIn(sd, ip)
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions && path != "/pc/join" && path != "/api/v1/device/exit" && path != "/api/v1/device/lan" && path != "/api/v1/device/direct" && !isPersonPath(path) {
		if !auth.Same(sd.CSRF, sentCSRF(r)) {
			w.Header().Set("Vary", "Cookie")
			if path == "/login" && r.Method == http.MethodPost {
				sd.CSRF = ""
				s.loginPage(w, r, http.StatusBadRequest, sd, pageData{Error: "This page was open for too long. Enter your password again.", Stale: true})
			} else {
				s.httpError(w, path, http.StatusBadRequest, "CSRF token missing or invalid")
			}
			return r, false
		}
	}
	public := isPublicPath(path)
	switch {
	case path == "/api/health":
		w.Header().Set("Vary", "Cookie")
		return r, true
	case public && (strings.HasPrefix(path, "/i/") || strings.HasPrefix(path, "/login") || path == "/pc/join"):
		w.Header().Set("Vary", "Cookie")
	case public:
	case s.Config.Auth != "none" && !s.adminExists():
		if strings.HasPrefix(path, "/api/") {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "no admin account yet"})
		} else {
			http.Redirect(w, r, "/setup", http.StatusFound)
		}
		return r, false
	case !signedIn:
		w.Header().Set("Vary", "Cookie")
		if strings.HasPrefix(path, "/api/") {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "login required"})
			return r, false
		}
		if r.Method == http.MethodGet && strings.HasPrefix(path, "/app/") {
			at := r.URL.RequestURI()
			sd.TwoFANext = at[:min(len(at), 500)]
			s.CookieCodec.WriteCookie(w, sd)
		}
		http.Redirect(w, r, "/login", http.StatusFound)
		return r, false
	default:
		w.Header().Set("Vary", "Cookie")
		if strings.HasPrefix(path, "/api/") && !beforeTwoFactor(path) && s.needsTwoFactor() {
			writeV1Error(w, http.StatusForbidden, "two_factor_needed", "Set up two-factor sign-in first.")
			return r, false
		}
	}
	if isWebPage(r) && !s.Config.WebInterfaceOn() {
		s.renderTemplate(w, "notice.html", http.StatusForbidden, pageData{
			Title:   "Web interface off",
			Message: "The web interface is switched off. To turn it on again, run this on the server: " + core.WebOnCommand,
		})
		return r, false
	}
	return r, true
}

// needsTwoFactor: the admin's account opens everything, so a password alone never does. Without a second factor its session is
// good for setting one up, and for nothing else.
func (s *Server) needsTwoFactor() bool {
	return s.Config.Auth != "none" && !s.passwordOnly && !s.Accounts.TOTPEnabled()
}

func beforeTwoFactor(path string) bool {
	switch path {
	case "/api/v1/session", "/api/v1/ops/security.view", "/api/v1/ops/security.start_2fa", "/api/v1/ops/security.confirm_2fa", "/api/v1/ops/security.cancel_2fa":
		return true
	}
	return false
}

// tokenGate judges a request by its token alone.
func (s *Server) tokenGate(w http.ResponseWriter, r *http.Request, token string) (*http.Request, bool) {
	path, ip := r.URL.Path, clientIP(r)
	key, op := "app:"+ip, s.opCtx(r)
	op.CallerUser = ""
	if wait := s.Auth.Limiter.RetryAfter(key); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(wait))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many attempts"})
		return r, false
	}
	var tok *apptokens.Token
	if s.adminExists() {
		tok = s.AppTokens.Verify(token, ip)
	}
	unknown := func(result string) (*http.Request, bool) {
		op.Log("app_token", result)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or expired token"})
		return r, false
	}
	if tok == nil {
		_, _ = s.Auth.Limiter.Try(key)
		w.Header().Set("Vary", "Cookie")
		return unknown("failed")
	}
	s.Auth.Limiter.Reset(key)
	manages := tok.Scope == "manage" && s.Accounts.TOTPEnabled()
	refusal := ""
	if strings.HasPrefix(path, "/api/agent/") {
		// Its new key is confirmed from another address, which the root helper checks.
		if !manages || path != "/api/agent/vpn/confirm" && !op.FromDevice(r.Context(), tok.Device) {
			refusal = "This token cannot manage a PC."
		}
	} else if tok.Scope == "manage" && !manages {
		return unknown("manage disabled")
	} else {
		refusal = tokenRefused(r, tok, func() bool { return op.FromDevice(r.Context(), tok.Device) })
	}
	if refusal != "" {
		writeV1Error(w, http.StatusForbidden, "forbidden", refusal)
		return r, false
	}
	return r.WithContext(context.WithValue(r.Context(), ctxAppToken, tok)), true
}

// tokenRefused is why an app token may not make this request, or "".
func tokenRefused(r *http.Request, tok *apptokens.Token, fromDevice func() bool) string {
	switch at := r.Method + " " + r.URL.Path; {
	case at == "GET /api/stream" || at == "GET /api/v1/ops/app.status" || at == "POST /api/v1/ops/logs.send":
		return ""
	case at == "POST /api/v1/ops/app.set_exit":
		if !tok.MayWrite() {
			return "This app token cannot set an exit node."
		}
		if !fromDevice() {
			return "This app token is not from its own device."
		}
		return ""
	case r.Method == http.MethodPost:
		return "This app token cannot change anything."
	}
	return "This app token cannot access that."
}

func (s *Server) adminExists() bool {
	admin, err := s.Accounts.Load()
	return admin != nil || err != nil
}

func bodyLimit(path string) int64 {
	switch {
	case path == "/api/v1/files/backup":
		return backupBodyLimit
	case strings.HasPrefix(path, "/api/v1/ops/"):
		return opBodyLimit
	}
	return defaultFormLimit
}

// sentCSRF is the token of the header, or else of a form.
func sentCSRF(r *http.Request) string {
	if sent := r.Header.Get("X-CSRF-Token"); sent != "" {
		return sent
	}
	_ = r.ParseMultipartForm(defaultFormLimit) // any kind of form; what is none has no token
	return r.PostForm.Get("csrf")
}

// isPersonPath is signing in to the apps: that has no cookie, and so nothing that another page could misuse.
func isPersonPath(path string) bool {
	return path == "/api/v1/people/hello" || path == "/api/v1/people/login" || path == "/api/v1/people/join"
}

func isPublicPath(path string) bool {
	if isPersonPath(path) {
		return true
	}
	switch path {
	case "/api/health", "/manifest.webmanifest", "/sw.js", "/login", "/login/2fa", "/setup", "/pc/join", "/api/v1/device", "/api/v1/device/exit", "/api/v1/device/lan", "/api/v1/device/direct":
		return true
	}
	return strings.HasPrefix(path, "/static/") || strings.HasPrefix(path, "/login/passkey") || strings.HasPrefix(path, "/i/")
}

// isAdminPath is what only the admin needs: the pages, the operations, and signing in to them. An app has its token, a person a
// password for the apps, and an invitation its link. The first look at a server stays, by which the apps see that it is one of these.
func isAdminPath(r *http.Request) bool {
	path := r.URL.Path
	if _, app := apptokens.Bearer(r.Header.Get("Authorization")); app || path == "/login" && r.Method == http.MethodGet && wantsJSON(r) {
		return false
	}
	return !isPublicPath(path) || path == "/setup" || path == "/login" || strings.HasPrefix(path, "/login/") || strings.HasPrefix(path, "/static/app/")
}

func (s *Server) refuseOutside(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Vary", "Cookie")
	if strings.HasPrefix(r.URL.Path, "/api/") || wantsJSON(r) {
		writeV1Error(w, http.StatusForbidden, "inside_only", "This only works from inside the VPN.")
		return
	}
	s.renderTemplate(w, "notice.html", http.StatusForbidden, pageData{
		Title:   "Only from inside the VPN",
		Message: "Switch the VPN on, and open the address of this page inside it. To open it from everywhere again, run this on the server: " + core.WebOnCommand,
	})
}

// isWebPage is what goes when the web interface is switched off. The apps, passkeys, signing out and one-time links
// go on.
func isWebPage(r *http.Request) bool {
	switch path := r.URL.Path; path {
	case "/", "/app", "/manifest.webmanifest", "/static/login.js":
		return true
	case "/login", "/login/2fa", "/setup":
		return !wantsJSON(r)
	default:
		return strings.HasPrefix(path, "/app/") || strings.HasPrefix(path, "/static/app/")
	}
}

// wantsJSON is how the page and the apps ask for a form's data instead of the form.
func wantsJSON(r *http.Request) bool { return r.Header.Get("Accept") == "application/json" }

// opCtx is the context of an operation that this request asks for.
func (s *Server) opCtx(r *http.Request) core.OpContext {
	op := s.OpContext
	op.CallerIP, op.Straight = clientIP(r), r.Header.Get("X-OpsDesk-Straight") == "1"
	op.Inside = func() bool { return s.inside(r) != "" }
	if op.AppToken = appToken(r); op.AppToken != nil {
		op.CallerUser = "app:" + op.AppToken.Name
		return op
	}
	sd := s.CookieCodec.ReadRequest(r)
	op.CallerUser, op.SessionID = sd.User, sd.SID
	return op
}

// handleHealth tells a stranger, like the container's own check, no more than whether the VPN works.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	h := core.HealthStatus(r.Context(), s.OpContext)
	if !s.Auth.IsLoggedIn(s.CookieCodec.ReadRequest(r), clientIP(r)) || s.Config.InsideOnly() && s.inside(r) == "" {
		writeJSON(w, http.StatusOK, map[string]string{"state": h.State})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"state": h.State, "label": h.Label, "detail": h.Detail, "version": s.Config.Version, "time": time.Now().Unix(),
	})
}

func (s *Server) handleV1Index(w http.ResponseWriter, _ *http.Request) {
	writeResult(w, map[string]any{"version": apiV1Version, "operations": s.Registry.List()})
}

type stream struct {
	token string
	end   context.CancelFunc
}

// openStream makes room for one more: of one app's third the oldest ends. Nil: there are too many.
func (s *Server) openStream(token string, end context.CancelFunc) *stream {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	mine := slices.DeleteFunc(slices.Clone(s.streams), func(x *stream) bool { return x.token != token })
	if len(mine) >= maxAppStreamsEach {
		mine[0].end()
		s.streams = slices.DeleteFunc(s.streams, func(x *stream) bool { return x == mine[0] })
	}
	if len(s.streams) >= maxAppStreams {
		return nil
	}
	made := &stream{token, end}
	s.streams = append(s.streams, made)
	return made
}

func (s *Server) closeStream(done *stream) {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	s.streams = slices.DeleteFunc(s.streams, func(x *stream) bool { return x == done })
}

// EndStreams ends the live streams, which would hold up a stop.
func (s *Server) EndStreams() {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	for _, x := range s.streams {
		x.end()
	}
}

// handleStream tells an app what app.status says, each time that changes.
func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	op := s.opCtx(r)
	if op.AppToken == nil {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), streamMaxLife)
	defer cancel()
	slot := s.openStream(op.AppToken.Hash, cancel)
	if slot == nil {
		w.Header().Set("Retry-After", "30")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "too many live streams open"})
		return
	}
	defer s.closeStream(slot)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	conn := http.NewResponseController(w)
	_ = conn.SetReadDeadline(time.Time{}) // this one stays open, and nothing more comes in
	send := func(text string) bool {
		_ = conn.SetWriteDeadline(time.Now().Add(time.Minute))
		_, err := io.WriteString(w, text)
		return errors.Join(err, conn.Flush()) == nil
	}
	send("retry: 5000\n\n")
	next := time.NewTicker(streamCheck)
	defer next.Stop()
	var last []byte
	for beat := time.Now(); ; {
		if !s.AppTokens.Valid(op.AppToken) || op.AppToken.Scope == "manage" && !s.Accounts.TOTPEnabled() {
			return
		}
		now, err := json.Marshal(core.AppStatus(ctx, op, false))
		if err == nil && !bytes.Equal(now, last) {
			if last = now; !send("event: status\ndata: " + string(now) + "\n\n") {
				return
			}
		}
		if time.Since(beat) >= streamHeartbeat {
			if beat = time.Now(); !send("event: ping\ndata: {}\n\n") {
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-next.C:
		}
	}
}

// handleOp runs an operation: with GET when it only reads and its input is in the query, or with POST.
func (s *Server) handleOp(w http.ResponseWriter, r *http.Request) {
	spec, ok := s.Registry.Public(r.PathValue("opID"))
	if !ok {
		writeV1Error(w, http.StatusNotFound, "not_found", "No such operation.")
		return
	}
	query := r.Method != http.MethodPost
	if query && spec.Mode != core.ModeRead {
		writeV1Error(w, http.StatusMethodNotAllowed, "method_not_allowed", "This operation changes something: use POST.")
		return
	}
	data := core.QueryData(r.URL.Query())
	if !query {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeV1Error(w, http.StatusRequestEntityTooLarge, "request_entity_too_large", "Request body too large.")
			return
		}
		if data, err = core.DecodeBody(raw); err != nil {
			refuse(w, err)
			return
		}
	}
	input, err := spec.Input(data, query)
	var result any
	if err == nil {
		result, err = s.Registry.Execute(r.Context(), spec.ID, s.opCtx(r), input)
	}
	if err != nil {
		refuse(w, err)
		return
	}
	writeResult(w, result)
}

// handleOldLogs takes the lines that the apps up to 4.3 send every minute, and keeps none of them. They try the same
// ones again and again after any other answer than this.
func (s *Server) handleOldLogs(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	writeResult(w, map[string]any{})
}

func refuse(w http.ResponseWriter, err error) {
	var known *core.OpError
	if errors.As(err, &known) {
		writeV1Error(w, known.Status, known.Code, known.Message)
		return
	}
	writeV1Error(w, http.StatusInternalServerError, "internal", err.Error())
}

// refuseStranger is refuse where nobody signed in. What went wrong inside can name files, programs and addresses of this server, so it is only in the log.
func refuseStranger(w http.ResponseWriter, r *http.Request, err error) {
	known := &core.OpError{Code: "internal", Status: http.StatusInternalServerError}
	if errors.As(err, &known) && known.Code != "helper_failed" && known.Code != "refused" {
		refuse(w, err)
		return
	}
	log.Printf("%s was refused: %v", r.URL.Path, err)
	writeV1Error(w, known.Status, known.Code, "The server could not do this now. Try again, or ask whoever runs it: the reason is in its log.")
}

func writeResult(w http.ResponseWriter, result any) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": result})
}

func writeV1Error(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": map[string]string{"code": code, "message": message}})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	data, err := json.Marshal(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)+1))
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}
