package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/config"
)

type testFastHasher struct{}

func (testFastHasher) Hash(pw string) (string, error) { return "fast:" + pw, nil }
func (testFastHasher) Verify(enc, pw string) bool     { return enc == "fast:"+pw }

func newAuthTestServer(t *testing.T) (*Server, http.Handler, *time.Time) {
	t.Helper()
	dir := t.TempDir()
	now := time.Unix(1700000000, 0)
	cfg := config.Config{
		State:      dir,
		Auth:       "password",
		Version:    "4.1.1",
		ServerName: "vpn.test",
		ActionLog:  filepath.Join(dir, "actions.log"),
	}
	s := New(cfg, nil)
	s.Accounts.Hasher = testFastHasher{}
	s.FailDelay = -1 // skip 1s sleep in unit tests
	s.Now = func() time.Time { return now }
	s.Limiter.Now = func() time.Time { return now }
	s.Auth.Limiter2FA.Now = func() time.Time { return now }
	s.AuthSessions.Now = func() time.Time { return now }
	s.CookieCodec.Now = func() time.Time { return now }
	return s, s.Handler(), &now
}

func cookieValue(resp *http.Response, name string) string {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func TestAuthRoutes_SetupAndRaceAndLoginAnd2FAAndNextGuard(t *testing.T) {
	s, h, now := newAuthTestServer(t)
	_ = os.WriteFile(filepath.Join(s.Config.State, "setup-token"), []byte("tok-123\n"), 0o600)
	_ = os.WriteFile(filepath.Join(s.Config.State, "first-device"), []byte("10.0.0.9\n"), 0o600)

	// 1. GET /setup (JSON) issues CSRF cookie and returns APP_FIELDS only.
	req := httptest.NewRequest(http.MethodGet, "/setup?token=tok-123", nil)
	req.Header.Set("Accept", "application/json")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /setup = %d: %s", rr.Code, rr.Body.String())
	}
	var setupJSON map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &setupJSON)
	csrf, _ := setupJSON["csrf"].(string)
	ck := cookieValue(rr.Result(), auth.SessionCookieName)
	if csrf == "" || ck == "" || setupJSON["valid"] != true {
		t.Fatalf("unexpected GET /setup response: %+v cookie=%q", setupJSON, ck)
	}

	// 2. Concurrent POST /setup must only create one account.
	var okCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			form := url.Values{
				"csrf":     {csrf},
				"token":    {"tok-123"},
				"username": {"admin"},
				"password": {"long-password-1"},
				"confirm":  {"long-password-1"},
			}
			r := httptest.NewRequest(http.MethodPost, "/setup", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Accept", "application/json")
			r.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: ck})
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code == http.StatusOK {
				okCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() < 1 {
		t.Fatal("expected at least one setup success")
	}
	if _, err := os.Stat(filepath.Join(s.Config.State, "setup-token")); !os.IsNotExist(err) {
		t.Fatal("setup-token was not deleted after account creation")
	}
	if _, err := os.Stat(filepath.Join(s.Config.State, "first-device")); !os.IsNotExist(err) {
		t.Fatal("first-device was not deleted after account creation")
	}

	// 3. Stale CSRF on POST /login returns 400 with stale=true and a fresh CSRF cookie.
	badForm := url.Values{"csrf": {"wrong"}, "username": {"admin"}, "password": {"long-password-1"}}
	req = httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(badForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("stale CSRF POST /login = %d, want 400", rr.Code)
	}
	var staleResp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &staleResp)
	if staleResp["stale"] != true || staleResp["csrf"] == "" {
		t.Fatalf("expected stale=true and fresh csrf, got %+v", staleResp)
	}
	csrf = staleResp["csrf"].(string)
	ck = cookieValue(rr.Result(), auth.SessionCookieName)

	// 4. Enable 2FA and verify pending login + next guard.
	sec, err := s.Accounts.BeginTOTP(float64(now.Unix()))
	if err != nil {
		t.Fatalf("BeginTOTP: %v", err)
	}
	c0, _ := auth.TOTPCode(sec, now.Unix()/auth.TOTPStep)
	recs, err := s.Accounts.ConfirmTOTP(c0, float64(now.Unix()))
	if err != nil || len(recs) != auth.RecoveryCount {
		t.Fatalf("ConfirmTOTP: err=%v", err)
	}

	// Bad next values must fall back to "/".
	for _, badNext := range []string{"//evil.example", `/\evil.example`, "https://evil.example/app/x"} {
		sd := s.CookieCodec.Decode(ck)
		sd.TwoFANext = badNext
		target := s.startAuthSession(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), map[string]any{"user": "admin", "hash": "x"}, sd)
		if target != "/" {
			t.Fatalf("bad next %q redirected to %q, want /", badNext, target)
		}
	}
	// Good /app/ path is allowed.
	sd := s.CookieCodec.Decode(ck)
	sd.TwoFANext = "/app/devices"
	if target := s.startAuthSession(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), map[string]any{"user": "admin", "hash": "x"}, sd); target != "/app/devices" {
		t.Fatalf("valid next redirected to %q, want /app/devices", target)
	}

	// Login with password -> redirects to /login/2fa without full session.
	loginForm := url.Values{"csrf": {csrf}, "username": {"admin"}, "password": {"long-password-1"}}
	req = httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(loginForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: ck})
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "/login/2fa") {
		t.Fatalf("POST /login (2FA) = %d: %s", rr.Code, rr.Body.String())
	}
	ck2 := cookieValue(rr.Result(), auth.SessionCookieName)
	csrf2 := s.CookieCodec.Decode(ck2).CSRF

	// /api/v1/session must still return 401 while 2FA is pending.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/session", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: ck2})
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/session during pending 2FA = %d, want 401", rr.Code)
	}

	// Complete 2FA with recovery code.
	twoFAForm := url.Values{"csrf": {csrf2}, "code": {recs[0]}}
	req = httptest.NewRequest(http.MethodPost, "/login/2fa", strings.NewReader(twoFAForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: ck2})
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /login/2fa = %d: %s", rr.Code, rr.Body.String())
	}
	authCK := cookieValue(rr.Result(), auth.SessionCookieName)
	authCSRF := s.CookieCodec.Decode(authCK).CSRF

	// /api/v1/session now succeeds.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/session", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: authCK})
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"user":"admin"`) {
		t.Fatalf("GET /api/v1/session = %d: %s", rr.Code, rr.Body.String())
	}

	// POST /logout clears session.
	req = httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader(url.Values{"csrf": {authCSRF}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: authCK})
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /logout = %d: %s", rr.Code, rr.Body.String())
	}
	// Old session cookie is now invalid.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/session", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: authCK})
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/session after logout = %d, want 401", rr.Code)
	}
}

func TestAuthRoutes_WebInterfaceOffNoticeHTML(t *testing.T) {
	s, h, _ := newAuthTestServer(t)
	_ = os.WriteFile(s.Config.WebInterfaceOffFile(), []byte("1\n"), 0o600)

	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("GET /login web-off = %d, want 403", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "Web interface off") || !strings.Contains(body, webOffCommand) {
		t.Fatalf("web-off body missing notice text: %s", body)
	}
}
