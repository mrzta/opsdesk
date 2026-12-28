package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/passkey"
	"github.com/mrzta/opsdesk/internal/proxy"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/actionlog"
	"github.com/mrzta/opsdesk/internal/auth"
)

const (
	pending2FASecs = 300
	webOffMessage  = "The web interface is switched off. Use the OpsDesk app for Windows or Android. To turn it on again, open Settings in the app, or run this on the server: " + webOffCommand
)

func (s *Server) readCookieSession(r *http.Request) auth.SessionData {
	if s.CookieCodec == nil {
		return auth.SessionData{}
	}
	return s.CookieCodec.ReadRequest(r)
}

func (s *Server) ensureCSRF(w http.ResponseWriter, r *http.Request, sd *auth.SessionData) string {
	if sd.CSRF == "" {
		tok, err := auth.NewCSRFToken()
		if err == nil {
			sd.CSRF = tok
			if s.CookieCodec != nil {
				s.CookieCodec.WriteCookie(w, *sd)
			}
		}
	}
	return sd.CSRF
}

func (s *Server) logAction(action, user, ip, result string, extra ...actionlog.Field) {
	if s.ActionLog == nil {
		return
	}
	if user == "" {
		if s.Config.Auth == "none" {
			user = "internal"
		} else {
			user = "-"
		}
	}
	s.ActionLog.Record(action, user, ip, "", result, extra...)
}

func signedInAs(admin map[string]any) string {
	user, _ := admin["user"].(string)
	return user
}

func (s *Server) nowTime() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) setupTokenPath() string {
	if s.Config.State == "" {
		return ""
	}
	return filepath.Join(s.Config.State, "setup-token")
}

func (s *Server) firstDevicePath() string {
	if s.Config.State == "" {
		return ""
	}
	return filepath.Join(s.Config.State, "first-device")
}

func (s *Server) readSetupToken() string {
	p := s.setupTokenPath()
	if p == "" {
		return ""
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func (s *Server) fromFirstDevice(ip string) bool {
	p := s.firstDevicePath()
	if p == "" || ip == "" {
		return false
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(data)) == ip
}

func (s *Server) startAuthSession(w http.ResponseWriter, r *http.Request, admin map[string]any, prev auth.SessionData) string {
	wanted := prev.TwoFANext
	user, _ := admin["user"].(string)
	csrf, _ := auth.NewCSRFToken()
	sd := auth.SessionData{
		User:      user,
		Permanent: true,
		FP:        auth.Fingerprint(admin),
		CSRF:      csrf,
	}
	if s.AuthSessions != nil {
		ip, _ := r.Context().Value(ctxClientIP).(string)
		if sid, err := s.AuthSessions.Create(r.UserAgent(), ip); err == nil {
			sd.SID = sid
		}
	}
	if s.CookieCodec != nil {
		s.CookieCodec.WriteCookie(w, sd)
	}
	if strings.HasPrefix(wanted, "/app/") {
		return wanted
	}
	return "/"
}

func (s *Server) respondPage(w http.ResponseWriter, r *http.Request, tmpl string, status int, sd *auth.SessionData, data pageData, appExtras map[string]any) {
	csrf := s.ensureCSRF(w, r, sd)
	data.CSRF = csrf
	if !wantsExactJSON(r) {
		s.renderTemplate(w, tmpl, status, data)
		return
	}
	out := map[string]any{
		"ok":   status < 400,
		"csrf": csrf,
	}
	for k, v := range appExtras {
		out[k] = v
	}
	writeJSON(w, status, out)
}

func (s *Server) respondGo(w http.ResponseWriter, r *http.Request, target string) {
	if wantsExactJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "next": target})
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Server) renderWebOff(w http.ResponseWriter) {
	s.renderTemplate(w, "notice.html", http.StatusForbidden, pageData{
		Title:   "Web interface off",
		Message: webOffMessage,
	})
}

func (s *Server) renderLoginPage(w http.ResponseWriter, r *http.Request, status int, sd *auth.SessionData, errMsg string, stale bool) {
	noAdmin := !s.adminExists()
	ip, _ := r.Context().Value(ctxClientIP).(string)
	setupReady := noAdmin && s.fromFirstDevice(ip)
	at := core.PasskeySignInAt(r.Context(), s.opCtx(r))
	// A browser only uses a passkey at the address it was made for; elsewhere the page links there.
	here := at != "" && strings.TrimPrefix(at, "https://") == strings.ToLower(proxy.ClientHost(r, s.Config.TrustedProxies))
	if here {
		at = ""
	}
	extras := map[string]any{
		"no_admin":    noAdmin,
		"setup_ready": setupReady,
		"passkeys":    here,
		"passkeys_at": at,
	}
	if errMsg != "" {
		extras["error"] = errMsg
	}
	if stale {
		extras["stale"] = true
	}
	s.respondPage(w, r, "login.html", status, sd, pageData{
		NoAdmin:    noAdmin,
		SetupReady: setupReady,
		Error:      errMsg,
		Stale:      stale,
		Passkeys:   here,
		PasskeysAt: at,
	}, extras)
}

func (s *Server) handleFirstRun(w http.ResponseWriter, r *http.Request) {
	sd := s.readCookieSession(r)
	if s.adminExists() {
		s.respondGo(w, r, "/login")
		return
	}
	ip, _ := r.Context().Value(ctxClientIP).(string)
	expected := s.readSetupToken()
	given := r.FormValue("token")
	if given == "" {
		given = r.URL.Query().Get("token")
	}
	if given == "" && s.fromFirstDevice(ip) {
		given = expected
	}
	valid := expected != "" && subtle.ConstantTimeCompare([]byte(given), []byte(expected)) == 1

	if r.Method == http.MethodGet {
		tok := ""
		if valid {
			tok = given
		}
		s.respondPage(w, r, "first_run.html", http.StatusOK, &sd, pageData{
			Valid: valid,
			Token: tok,
		}, map[string]any{"valid": valid})
		return
	}

	if s.Limiter != nil && s.Limiter.TooMany(ip) {
		msg := "Too many attempts. Wait 5 minutes."
		s.respondPage(w, r, "first_run.html", http.StatusTooManyRequests, &sd, pageData{
			Valid: false,
			Error: msg,
		}, map[string]any{"valid": false, "error": msg})
		return
	}
	if !valid {
		if s.Limiter != nil {
			s.Limiter.RecordFail(ip)
		}
		s.logAction("first_run", sd.User, ip, "bad token")
		s.respondPage(w, r, "first_run.html", http.StatusForbidden, &sd, pageData{
			Valid: false,
		}, map[string]any{"valid": false})
		return
	}
	user := strings.TrimSpace(r.PostFormValue("username"))
	pw := r.PostFormValue("password")
	confirm := r.PostFormValue("confirm")
	again := func(errMsg string) {
		s.respondPage(w, r, "first_run.html", http.StatusBadRequest, &sd, pageData{
			Valid: true,
			Token: given,
			User:  user,
			Error: errMsg,
		}, map[string]any{"valid": true, "error": errMsg})
	}
	if pw != confirm {
		again("The passwords don't match.")
		return
	}
	if s.Accounts == nil {
		again("Account store unavailable.")
		return
	}
	if err := s.Accounts.CreateAccount(user, pw); err != nil {
		msg := err.Error()
		if len(msg) > 0 {
			msg = strings.ToUpper(msg[:1]) + msg[1:]
		}
		if !strings.HasSuffix(msg, ".") {
			msg += "."
		}
		again(msg)
		return
	}
	_ = os.Remove(s.setupTokenPath())
	_ = os.Remove(s.firstDevicePath())
	admin, _ := s.Accounts.Load(true)
	s.startAuthSession(w, r, admin, sd)
	s.logAction("first_run", user, ip, "", actionlog.Field{Key: "admin", Value: user})
	s.respondGo(w, r, "/")
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.Config.Auth == "none" {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	sd := s.readCookieSession(r)
	if r.Method == http.MethodGet {
		s.renderLoginPage(w, r, http.StatusOK, &sd, "", false)
		return
	}
	ip, _ := r.Context().Value(ctxClientIP).(string)
	if s.Limiter != nil {
		if wait := s.Limiter.RetryAfter(ip); wait > 0 {
			s.logAction("login", sd.User, ip, "rate-limited")
			s.renderLoginPage(w, r, http.StatusTooManyRequests, &sd,
				"Too many attempts. Try again in "+auth.WaitText(wait)+".", false)
			return
		}
	}
	var admin map[string]any
	if s.Accounts != nil {
		admin, _ = s.Accounts.Load(true)
	}
	user := r.PostFormValue("username")
	pw := r.PostFormValue("password")
	if s.Auth == nil || !s.Auth.CheckCredentials(admin, user, pw) {
		if s.Limiter != nil {
			s.Limiter.RecordFail(ip)
		}
		s.sleepFailDelay()
		s.logAction("login", sd.User, ip, "failed")
		s.renderLoginPage(w, r, http.StatusUnauthorized, &sd, "Invalid username or password.", false)
		return
	}
	if t, ok := admin["totp"].(map[string]any); ok && len(t) > 0 {
		adminUser, _ := admin["user"].(string)
		csrf, _ := auth.NewCSRFToken()
		nextSD := auth.SessionData{
			TwoFAUser: adminUser,
			TwoFAFP:   auth.Fingerprint(admin),
			TwoFAAt:   float64(s.nowTime().UnixNano()) / 1e9,
			TwoFANext: sd.TwoFANext,
			CSRF:      csrf,
		}
		if s.CookieCodec != nil {
			s.CookieCodec.WriteCookie(w, nextSD)
		}
		s.logAction("login", "-", ip, "password ok, waiting for 2fa")
		s.respondGo(w, r, "/login/2fa")
		return
	}
	if s.Limiter != nil {
		s.Limiter.Reset(ip)
	}
	target := s.startAuthSession(w, r, admin, sd)
	s.logAction("login", signedInAs(admin), ip, "")
	s.respondGo(w, r, target)
}

func (s *Server) pending2FAAdmin(sd *auth.SessionData) map[string]any {
	if sd == nil || sd.TwoFAUser == "" || sd.TwoFAFP == "" || s.Accounts == nil {
		return nil
	}
	admin, err := s.Accounts.Load(true)
	if err != nil || admin == nil {
		return nil
	}
	t, ok := admin["totp"].(map[string]any)
	if !ok || len(t) == 0 {
		return nil
	}
	nowSecs := float64(s.nowTime().UnixNano()) / 1e9
	adminUser, _ := admin["user"].(string)
	if nowSecs-sd.TwoFAAt > pending2FASecs || sd.TwoFAUser != adminUser || sd.TwoFAFP != auth.Fingerprint(admin) {
		return nil
	}
	return admin
}

func (s *Server) handleLogin2FA(w http.ResponseWriter, r *http.Request) {
	sd := s.readCookieSession(r)
	admin := s.pending2FAAdmin(&sd)
	if admin == nil {
		sd.TwoFAUser, sd.TwoFAFP, sd.TwoFAAt = "", "", 0
		if s.CookieCodec != nil {
			s.CookieCodec.WriteCookie(w, sd)
		}
		s.respondGo(w, r, "/login")
		return
	}
	if r.Method == http.MethodGet {
		s.respondPage(w, r, "login_2fa.html", http.StatusOK, &sd, pageData{}, nil)
		return
	}
	ip, _ := r.Context().Value(ctxClientIP).(string)
	key := "2fa:" + ip
	wait := 0
	if s.Limiter != nil {
		wait = s.Limiter.RetryAfter(key)
	}
	if s.Auth != nil && s.Auth.Limiter2FA != nil {
		if w2 := s.Auth.Limiter2FA.RetryAfter("account"); w2 > wait {
			wait = w2
		}
	}
	if wait > 0 {
		s.logAction("login", sd.User, ip, "2fa rate-limited")
		msg := "Too many attempts. Try again in " + auth.WaitText(wait) + "."
		s.respondPage(w, r, "login_2fa.html", http.StatusTooManyRequests, &sd,
			pageData{Error: msg}, map[string]any{"error": msg})
		return
	}
	how, _ := s.Accounts.CheckSecondFactor(r.PostFormValue("code"), float64(s.nowTime().UnixNano())/1e9)
	if how == "" {
		if s.Limiter != nil {
			s.Limiter.RecordFail(key)
		}
		if s.Auth != nil && s.Auth.Limiter2FA != nil {
			s.Auth.Limiter2FA.RecordFail("account")
		}
		s.sleepFailDelay()
		s.logAction("login", sd.User, ip, "2fa failed")
		msg := "That code is not right."
		s.respondPage(w, r, "login_2fa.html", http.StatusUnauthorized, &sd,
			pageData{Error: msg}, map[string]any{"error": msg})
		return
	}
	if s.Limiter != nil {
		s.Limiter.Reset(ip)
		s.Limiter.Reset(key)
	}
	if s.Auth != nil && s.Auth.Limiter2FA != nil {
		s.Auth.Limiter2FA.Reset("account")
	}
	target := s.startAuthSession(w, r, admin, sd)
	if how == "recovery" {
		s.logAction("login", signedInAs(admin), ip, "ok (recovery code)",
			actionlog.Field{Key: "recovery_left", Value: s.Accounts.RecoveryLeft()})
	} else {
		s.logAction("login", signedInAs(admin), ip, "ok (2fa)")
	}
	s.respondGo(w, r, target)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	ip, _ := r.Context().Value(ctxClientIP).(string)
	sd := s.readCookieSession(r)
	user := sd.User
	if user == "" && s.Config.Auth == "none" {
		user = "internal"
	}
	s.logAction("logout", user, ip, "")
	if s.AuthSessions != nil && sd.SID != "" {
		_ = s.AuthSessions.End(sd.SID)
	}
	if s.CookieCodec != nil {
		s.CookieCodec.ClearCookie(w)
	}
	s.respondGo(w, r, "/login")
}

func (s *Server) handleV1Session(w http.ResponseWriter, r *http.Request) {
	sd := s.readCookieSession(r)
	user := sd.User
	if user == "" && s.Config.Auth != "password" {
		user = "internal"
	}
	csrf := s.ensureCSRF(w, r, &sd)
	vpnReady := s.vpnReady(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"result": map[string]any{
			"user":        user,
			"csrf":        csrf,
			"app_version": s.Config.Version,
			"api_version": apiV1Version,
			"vpn_ready":   vpnReady,
		},
	})
}

func (s *Server) sleepFailDelay() {
	d := s.FailDelay
	if d == 0 {
		d = time.Second
	}
	if d > 0 {
		time.Sleep(d)
	}
}

// vpnReady is whether this machine has its VPN. Unknown counts as yes: only a clear "no" opens the setup.
func (s *Server) vpnReady(ctx context.Context) bool {
	if s.Helper == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var got struct {
		Configured *bool `json:"configured"`
	}
	if err := s.Helper.JSON(ctx, &got, "server-ready"); err != nil || got.Configured == nil {
		return true
	}
	return *got.Configured
}

func (s *Server) passkeyLimit(w http.ResponseWriter, r *http.Request) (key string, wait int) {
	ip, _ := r.Context().Value(ctxClientIP).(string)
	if ip == "" {
		ip = "-"
	}
	key = "passkey:" + ip
	if wait = s.Limiter.RetryAfter(key); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(wait))
		writeV1Error(w, http.StatusTooManyRequests, "rate_limited", "Too many attempts. Try again in "+auth.WaitText(wait)+".")
	}
	return key, wait
}

func (s *Server) handlePasskeyOptions(w http.ResponseWriter, r *http.Request) {
	if _, wait := s.passkeyLimit(w, r); wait > 0 {
		return
	}
	key, options := core.PasskeyLoginOptions(r.Context(), s.opCtx(r))
	if options == nil {
		writeV1Error(w, http.StatusNotFound, "unavailable", "Passkey sign-in is not available here.")
		return
	}
	sd := s.readCookieSession(r)
	sd.Passkey = key
	s.CookieCodec.WriteCookie(w, sd)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "publicKey": options})
}

func (s *Server) handlePasskeyLogin(w http.ResponseWriter, r *http.Request) {
	ip, _ := r.Context().Value(ctxClientIP).(string)
	sd := s.readCookieSession(r)
	key, wait := s.passkeyLimit(w, r)
	if wait > 0 {
		s.logAction("login", sd.User, ip, "passkey rate-limited")
		return
	}
	var body struct {
		Credential map[string]any `json:"credential"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, defaultFormLimit)).Decode(&body)
	challenge := sd.Passkey
	sd.Passkey = ""
	if err := core.UsePasskey(r.Context(), s.opCtx(r), passkey.Login, challenge, body.Credential); err != nil {
		s.Limiter.RecordFail(key)
		s.sleepFailDelay()
		s.logAction("login", sd.User, ip, "passkey failed", actionlog.Field{Key: "why", Value: err.Error()})
		if challenge != "" {
			s.CookieCodec.WriteCookie(w, sd)
		}
		writeV1Error(w, http.StatusUnauthorized, "passkey_failed", "That passkey did not work. Try again or use your password.")
		return
	}
	s.Limiter.Reset(key)
	admin, _ := s.Accounts.Load(true)
	target := s.startAuthSession(w, r, admin, sd)
	s.logAction("login", signedInAs(admin), ip, "ok (passkey)")
	if !strings.HasPrefix(target, "/app/") {
		target = "/app/"
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "next": target})
}
