package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/auth"
)

// The admin signs in with a password alone once, and then that account opens nothing before it has a second factor.
func TestTheAdminNeedsTwoFactor(t *testing.T) {
	s := serverWith(t, &box{online: map[string]bool{}}, 8, 1, "")
	cookie, csrf := "", ""
	do := func(method, at string, in any) (int, map[string]any) {
		body, kind := "", "application/json"
		if form, ok := in.(string); ok {
			body, kind = form+"&csrf="+csrf, "application/x-www-form-urlencoded"
		} else if in != nil {
			data, _ := json.Marshal(in)
			body = string(data)
		}
		r, w := httptest.NewRequest(method, at, strings.NewReader(body)), httptest.NewRecorder()
		for k, v := range map[string]string{"Accept": "application/json", "Content-Type": kind, "Cookie": cookie, "X-CSRF-Token": csrf} {
			r.Header.Set(k, v)
		}
		s.Handler().ServeHTTP(w, r)
		if set := w.Header().Get("Set-Cookie"); set != "" {
			cookie, _, _ = strings.Cut(set, ";")
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if inner, ok := out["result"].(map[string]any); ok {
			out = inner
		}
		if next, ok := out["csrf"].(string); ok {
			csrf = next
		}
		return w.Code, out
	}
	do("GET", "/login", nil)
	if code, out := do("POST", "/login", "username=admin&password="+password); code != http.StatusOK {
		t.Fatalf("signing in: %d %v", code, out)
	}
	closed := func(when string, want bool) {
		t.Helper()
		for _, at := range []string{"GET /api/v1/ops/clients.list", "POST /api/v1/ops/people.add", "GET /api/stream", "GET /api/v1/files/backup", "POST /api/v1/ops/security.disable_2fa"} {
			if at == "GET /api/stream" && !want {
				continue // it does not end
			}
			method, path, _ := strings.Cut(at, " ")
			code, out := do(method, path, map[string]string{"name": "anna"})
			err, _ := out["error"].(map[string]any)
			if (code == http.StatusForbidden && err["code"] == "two_factor_needed") != want {
				t.Errorf("%s: %s: %d %v", when, at, code, out)
			}
		}
	}
	if _, out := do("GET", "/api/v1/session", nil); out["two_factor"] != false {
		t.Errorf("the page is not told: %v", out)
	}
	closed("without a second factor", true)
	_, got := do("POST", "/api/v1/ops/security.start_2fa", map[string]string{"password": password})
	closed("halfway", true)
	key, _ := got["key"].(string)
	code, err := auth.TOTPCode(strings.ReplaceAll(key, " ", ""), time.Now().Unix()/auth.TOTPStep)
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.Sessions.Create("who stole the password", "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	if status, out := do("POST", "/api/v1/ops/security.confirm_2fa", map[string]string{"code": code}); status != http.StatusOK || out["codes"] == nil {
		t.Fatalf("%d %v", status, out)
	}
	if _, out := do("GET", "/api/v1/session", nil); out["two_factor"] != true {
		t.Errorf("the page is not told: %v", out)
	}
	closed("with it", false)
	if s.Sessions.CheckAndTouch(other, "203.0.113.7") {
		t.Error("who signed in with the password alone is in now")
	}
}
