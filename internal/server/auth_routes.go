package server

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/passkey"
	"github.com/mrzta/opsdesk/internal/proxy"
)

// Setting up the account, and signing in: with a password and a second factor, or with a passkey. Each is a page, and
// for the apps and the page itself the same as data.

const (
	secondFactorFor = 5 * time.Minute // after the password
	failDelay       = time.Second
)

// withCSRF makes sure that this browser has a token against forged requests.
func (s *Server) withCSRF(w http.ResponseWriter, sd auth.SessionData) string {
	if sd.CSRF == "" {
		sd.CSRF = auth.NewToken()
		s.CookieCodec.WriteCookie(w, sd)
	}
	return sd.CSRF
}

// respond is a page, or the same as data.
func (s *Server) respond(w http.ResponseWriter, r *http.Request, page string, status int, sd auth.SessionData, data pageData, asJSON map[string]any) {
	data.CSRF = s.withCSRF(w, sd)
	if !wantsJSON(r) {
		s.renderTemplate(w, page, status, data)
		return
	}
	asJSON["ok"], asJSON["csrf"] = status < 400, data.CSRF
	if data.Error != "" {
		asJSON["error"] = data.Error
	}
	writeJSON(w, status, asJSON)
}

func (s *Server) goTo(w http.ResponseWriter, r *http.Request, target string) {
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "next": target})
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// signIn starts a session, and is where to go now.
func (s *Server) signIn(w http.ResponseWriter, r *http.Request, admin map[string]any, before auth.SessionData) string {
	user, _ := admin["user"].(string)
	sid, _ := s.Sessions.Create(r.UserAgent(), clientIP(r)) // when it is not saved, the next request asks again
	core.SignedIn(s.opCtx(r), r.UserAgent())
	s.CookieCodec.WriteCookie(w, auth.SessionData{SID: sid, User: user, Permanent: true, FP: auth.Fingerprint(admin), CSRF: auth.NewToken()})
	if strings.HasPrefix(before.TwoFANext, "/app/") {
		return before.TwoFANext
	}
	return "/"
}

// as is the context of a request for the log, from now on by the admin.
func as(op core.OpContext, admin map[string]any) core.OpContext {
	op.CallerUser, _ = admin["user"].(string)
	return op
}

func (s *Server) readState(name string) string {
	data, _ := os.ReadFile(s.Config.Path(name))
	return strings.TrimSpace(string(data))
}

func (s *Server) handleFirstRun(w http.ResponseWriter, r *http.Request) {
	if s.adminExists() {
		s.goTo(w, r, "/login")
		return
	}
	op, sd, expected, given := s.opCtx(r), s.CookieCodec.ReadRequest(r), s.readState("setup-token"), r.FormValue("token")
	valid := auth.Same(expected, given)
	page := func(status int, data pageData) {
		if data.Valid {
			data.Token = given
		}
		s.respond(w, r, "first_run.html", status, sd, data, map[string]any{"valid": data.Valid})
	}
	if r.Method != http.MethodPost {
		page(http.StatusOK, pageData{Valid: valid})
		return
	}
	if s.Auth.Limiter.RetryAfter(op.CallerIP) > 0 {
		page(http.StatusTooManyRequests, pageData{Error: "Too many attempts. Wait 5 minutes."})
		return
	}
	if !valid {
		_, _ = s.Auth.Limiter.Try(op.CallerIP)
		op.Log("first_run", "bad token")
		page(http.StatusForbidden, pageData{})
		return
	}
	user, password := strings.TrimSpace(r.PostFormValue("username")), r.PostFormValue("password")
	problem := ""
	if password != r.PostFormValue("confirm") {
		problem = "The passwords don't match."
	} else if err := s.Accounts.CreateAccount(user, password); err != nil {
		problem = strings.TrimSuffix(strings.ToUpper(err.Error()[:1])+err.Error()[1:], ".") + "."
	}
	if problem != "" {
		page(http.StatusBadRequest, pageData{Valid: true, User: user, Error: problem})
		return
	}
	_ = os.Remove(s.Config.Path("setup-token"))
	admin, _ := s.Accounts.Load()
	s.signIn(w, r, admin, sd)
	as(op, admin).Log("first_run", "", core.Field{Key: "admin", Value: user})
	s.goTo(w, r, "/")
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request, status int, sd auth.SessionData, data pageData) {
	data.NoAdmin = !s.adminExists()
	// A browser only uses a passkey at the address it was made for; elsewhere the page links there.
	data.PasskeysAt = core.PasskeySignInAt(s.OpContext)
	if host, ok := strings.CutPrefix(data.PasskeysAt, "https://"); ok && strings.EqualFold(host, proxy.ClientHost(r, s.Config.TrustedProxies)) {
		data.Passkeys, data.PasskeysAt = true, ""
	}
	asJSON := map[string]any{"no_admin": data.NoAdmin, "passkeys": data.Passkeys, "passkeys_at": data.PasskeysAt}
	if data.Stale {
		asJSON["stale"] = true
	}
	s.respond(w, r, "login.html", status, sd, data, asJSON)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.Auth.Enabled {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	op, sd := s.opCtx(r), s.CookieCodec.ReadRequest(r)
	if r.Method != http.MethodPost {
		s.loginPage(w, r, http.StatusOK, sd, pageData{})
		return
	}
	limiter := s.Auth.Limiter
	if wait, first := limiter.Try(op.CallerIP); wait > 0 {
		if first {
			op.Log("login", "rate-limited")
		}
		s.loginPage(w, r, http.StatusTooManyRequests, sd, pageData{Error: tooMany(wait)})
		return
	}
	admin, _ := s.Accounts.Load()
	right, busy := s.Auth.CheckCredentials(admin, r.PostFormValue("username"), r.PostFormValue("password"))
	if busy {
		limiter.Undo(op.CallerIP)
		s.loginPage(w, r, http.StatusServiceUnavailable, sd, pageData{Error: auth.Busy})
		return
	}
	if !right {
		time.Sleep(failDelay)
		op.Log("login", "failed")
		if n := s.guesses.Add(); n > 0 {
			op.Log("login", fmt.Sprintf("%d wrong passwords within a day", n))
			core.Guessed(op, n)
		}
		s.loginPage(w, r, http.StatusUnauthorized, sd, pageData{Error: "Invalid username or password."})
		return
	}
	if auth.HasTOTP(admin) {
		limiter.Undo(op.CallerIP)
		user, _ := admin["user"].(string)
		s.CookieCodec.WriteCookie(w, auth.SessionData{
			TwoFAUser: user, TwoFAFP: auth.Fingerprint(admin), TwoFAAt: float64(time.Now().Unix()), TwoFANext: sd.TwoFANext, CSRF: auth.NewToken(),
		})
		op.CallerUser = "-"
		op.Log("login", "password ok, waiting for 2fa")
		s.goTo(w, r, "/login/2fa")
		return
	}
	limiter.Reset(op.CallerIP)
	target := s.signIn(w, r, admin, sd)
	as(op, admin).Log("login", "")
	s.goTo(w, r, target)
}

func tooMany(wait int) string { return "Too many attempts. Try again in " + auth.WaitText(wait) + "." }

func (s *Server) handleLogin2FA(w http.ResponseWriter, r *http.Request) {
	op, sd := s.opCtx(r), s.CookieCodec.ReadRequest(r)
	admin, _ := s.Accounts.Load()
	since := time.Since(time.Unix(int64(sd.TwoFAAt), 0))
	if sd.TwoFAUser == "" || sd.TwoFAUser != admin["user"] || sd.TwoFAFP != auth.Fingerprint(admin) || since > secondFactorFor || !auth.HasTOTP(admin) {
		sd.TwoFAUser, sd.TwoFAFP, sd.TwoFAAt = "", "", 0
		s.CookieCodec.WriteCookie(w, sd)
		s.goTo(w, r, "/login")
		return
	}
	page := func(status int, problem string) {
		s.respond(w, r, "login_2fa.html", status, sd, pageData{Error: problem}, map[string]any{})
	}
	if r.Method != http.MethodPost {
		page(http.StatusOK, "")
		return
	}
	how, wait, first := s.Auth.SecondFactor(op.CallerIP, r.PostFormValue("code"))
	if wait > 0 {
		if first {
			op.Log("login", "2fa rate-limited")
		}
		page(http.StatusTooManyRequests, tooMany(wait))
		return
	}
	if how == "" {
		time.Sleep(failDelay)
		op.Log("login", "2fa failed")
		if n := s.codes.Add(); n > 0 {
			core.Knows(op, n)
		}
		page(http.StatusUnauthorized, "That code is not right.")
		return
	}
	s.Auth.Limiter.Reset(op.CallerIP)
	target := s.signIn(w, r, admin, sd)
	if op = as(op, admin); how == "recovery" {
		op.Log("login", "ok (recovery code)", core.Field{Key: "recovery_left", Value: s.Accounts.RecoveryLeft()})
	} else {
		op.Log("login", "ok (2fa)")
	}
	s.goTo(w, r, target)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	op := s.opCtx(r)
	op.Log("logout", "")
	_ = s.Sessions.End(op.SessionID)
	s.CookieCodec.ClearCookie(w)
	s.goTo(w, r, "/login")
}

func (s *Server) handleV1Session(w http.ResponseWriter, r *http.Request) {
	sd := s.CookieCodec.ReadRequest(r)
	writeResult(w, map[string]any{
		"user": cmp.Or(sd.User, "internal"), "csrf": s.withCSRF(w, sd), "app_version": s.Config.Version, "api_version": apiV1Version, "vpn_ready": s.VPNReady(r.Context()),
		"two_factor": !s.needsTwoFactor(), "address": s.PublicURL(),
	})
}

func passkeyWait(w http.ResponseWriter, wait int) {
	w.Header().Set("Retry-After", strconv.Itoa(wait))
	writeV1Error(w, http.StatusTooManyRequests, "rate_limited", tooMany(wait))
}

func (s *Server) handlePasskeyOptions(w http.ResponseWriter, r *http.Request) {
	op := s.opCtx(r)
	if wait := s.Auth.Limiter.RetryAfter("passkey:" + op.CallerIP); wait > 0 {
		passkeyWait(w, wait)
		return
	}
	if !s.passkeys.Allow(op.CallerIP) { // there is room for only so many, and a new one pushes out the oldest
		passkeyWait(w, 600)
		return
	}
	key, options := core.PasskeyLoginOptions(r.Context(), op)
	if options == nil {
		writeV1Error(w, http.StatusNotFound, "unavailable", "Passkey sign-in is not available here.")
		return
	}
	sd := s.CookieCodec.ReadRequest(r)
	sd.Passkey = key
	s.CookieCodec.WriteCookie(w, sd)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "publicKey": options})
}

func (s *Server) handlePasskeyLogin(w http.ResponseWriter, r *http.Request) {
	op, sd := s.opCtx(r), s.CookieCodec.ReadRequest(r)
	key := "passkey:" + op.CallerIP
	if wait, first := s.Auth.Limiter.Try(key); wait > 0 {
		if first {
			op.Log("login", "passkey rate-limited")
		}
		passkeyWait(w, wait)
		return
	}
	var body struct {
		Credential map[string]any `json:"credential"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, defaultFormLimit)).Decode(&body)
	challenge := sd.Passkey
	if err := core.UsePasskey(r.Context(), op, passkey.Login, challenge, body.Credential); err != nil {
		time.Sleep(failDelay)
		op.Log("login", "passkey failed", core.Field{Key: "why", Value: err.Error()})
		if sd.Passkey = ""; challenge != "" {
			s.CookieCodec.WriteCookie(w, sd)
		}
		writeV1Error(w, http.StatusUnauthorized, "passkey_failed", core.PasskeyFailed)
		return
	}
	s.Auth.Limiter.Reset(key)
	admin, _ := s.Accounts.Load()
	target := s.signIn(w, r, admin, sd)
	as(op, admin).Log("login", "ok (passkey)")
	if target == "/" {
		target = "/app/"
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "next": target})
}
