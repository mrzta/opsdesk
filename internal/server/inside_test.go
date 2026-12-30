package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/proxy"
)

// The owner can close the admin's pages to everybody outside the VPN. Nothing that the apps and the invited need goes with them.
func TestTheAdminOnlyFromInside(t *testing.T) {
	b := &box{online: map[string]bool{}, devices: []map[string]any{
		{"name": "pc", "pubkey": "P", "ip": "10.8.0.9", "enabled": true}, {"name": "lost", "pubkey": "L", "ip": "10.8.0.10", "enabled": false},
	}}
	s := serverWith(t, b, 8, 1, "")
	s.passwordOnly = true
	const inside, outside = "10.8.0.9:5000", "203.0.113.7:5000"
	sid, err := s.Sessions.Create("a browser", "10.8.0.9")
	if err != nil {
		t.Fatal(err)
	}
	admin, _ := s.Accounts.Load()
	cookie := httptest.NewRecorder()
	s.CookieCodec.WriteCookie(cookie, auth.SessionData{SID: sid, User: "admin", FP: auth.Fingerprint(admin), CSRF: "c"})
	ask := func(from, method, at, body string, more ...string) *httptest.ResponseRecorder {
		r, w := httptest.NewRequest(method, "https://203.0.113.5:8090"+at, strings.NewReader(body)), httptest.NewRecorder()
		r.RemoteAddr = from
		r.Header.Set("Cookie", cookie.Header().Get("Set-Cookie"))
		r.Header.Set("X-CSRF-Token", "c")
		for i := 0; i < len(more); i += 2 {
			r.Header.Set(more[i], more[i+1])
		}
		s.Handler().ServeHTTP(w, r)
		s.Fresh()
		return w
	}
	turn := func(from, on string) (int, string) {
		w := ask(from, http.MethodPost, "/api/v1/ops/web_interface.inside_only", `{"on":`+on+`}`, "Content-Type", "application/json")
		return w.Code, w.Body.String()
	}

	if code, text := turn(outside, "true"); code != http.StatusConflict || s.Config.InsideOnly() {
		t.Fatalf("somebody outside locks themselves out: %d %s", code, text)
	}
	if w := ask(outside, http.MethodGet, "/login", ""); w.Code != http.StatusOK {
		t.Fatalf("the sign-in page before: %d", w.Code)
	}
	// Through a proxy on a device of the VPN it would be closed from the next request on.
	if w := ask(inside, http.MethodPost, "/api/v1/ops/web_interface.inside_only", `{"on":true}`, "Content-Type", "application/json", "X-Forwarded-For", "203.0.113.7"); w.Code != http.StatusConflict || s.Config.InsideOnly() {
		t.Fatalf("somebody behind a proxy locks themselves out: %d %s", w.Code, w.Body)
	}
	if code, text := turn(inside, "true"); code != http.StatusOK || !s.Config.InsideOnly() {
		t.Fatalf("switching it on: %d %s", code, text)
	}

	closed := []string{"GET /", "GET /app", "GET /app/people", "GET /static/app/index.js", "GET /login", "POST /login", "GET /login/2fa", "POST /login/2fa",
		"POST /login/passkey/options", "POST /login/passkey", "GET /setup", "POST /setup", "GET /api/v1", "GET /api/v1/session", "GET /api/v1/ops/clients.list",
		"POST /api/v1/ops/clients.add", "GET /api/v1/files/backup", "POST /api/v1/files/backup/locked", "GET /api/stream", "GET /nothing"}
	for _, at := range closed {
		method, path, _ := strings.Cut(at, " ")
		// The admin's own session does not help outside, and neither does a header that names an address inside.
		for _, more := range [][]string{nil, {"X-Forwarded-For", "10.8.0.9"}, {"X-Real-IP", "10.8.0.9"}, {"X-OpsDesk-Device", "1"}, {"Accept", "application/json", "X-Forwarded-For", "10.8.0.9"}} {
			if at == "GET /login" && len(more) == 4 {
				continue // the first look of the apps
			}
			w := ask(outside, method, path, "", more...)
			if text := w.Body.String(); w.Code != http.StatusForbidden || !strings.Contains(text, "from inside the VPN") {
				t.Errorf("%s %v from outside: %d %.100s", at, more, w.Code, text)
			}
		}
		if w := ask("10.8.0.10:5000", method, path, ""); w.Code != http.StatusForbidden {
			t.Errorf("%s from a device that is switched off: %d", at, w.Code)
		}
		if w := ask(inside, method, path, "", "X-Forwarded-For", "10.8.0.9"); w.Code != http.StatusForbidden {
			t.Errorf("%s through an unknown proxy that is on the VPN: %d", at, w.Code)
		}
	}

	// What stays open.
	var first struct {
		OK   bool
		CSRF string
	}
	if w := ask(outside, http.MethodGet, "/login", "", "Accept", "application/json"); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &first) != nil || !first.OK || first.CSRF == "" {
		t.Errorf("the apps do not know the server any more: %d %s", w.Code, w.Body)
	}
	for _, at := range []string{"GET /api/health", "GET /i/abc", "GET /static/site.css", "POST /api/v1/people/hello", "POST /api/v1/people/login", "POST /api/v1/people/join", "POST /pc/join", "GET /api/v1/device"} {
		method, path, _ := strings.Cut(at, " ")
		if w := ask(outside, method, path, "{}"); strings.Contains(w.Body.String(), "from inside the VPN") {
			t.Errorf("%s is closed too: %d", at, w.Code)
		}
	}
	if w := ask(outside, http.MethodGet, "/api/stream", "", "Authorization", "Bearer x"); w.Code != http.StatusUnauthorized {
		t.Errorf("an app with a token: %d", w.Code)
	}
	if w := ask(outside, http.MethodGet, "/api/v1/device", "", "X-OpsDesk-Device", "1"); w.Code != http.StatusForbidden {
		t.Errorf("a stranger as a device: %d", w.Code)
	}

	// Not even with the admin's session does a stranger hear more than whether it works.
	if w := ask(outside, http.MethodGet, "/api/health", ""); strings.Contains(w.Body.String(), "version") {
		t.Errorf("outside with a session: %s", w.Body)
	}
	if w := ask(inside, http.MethodGet, "/api/health", ""); !strings.Contains(w.Body.String(), "version") {
		t.Errorf("inside with a session: %s", w.Body)
	}
	// A proxy of the owner that passes on what a stranger claims, or that is on the VPN itself, opens nothing.
	s.Config.TrustedProxies = proxy.ParseNetworks("192.0.2.1 10.8.0.9")
	for _, from := range []string{"192.0.2.1:5000", inside} {
		for _, more := range [][]string{nil, {"X-Forwarded-For", "10.8.0.9"}, {"X-Forwarded-For", "10.8.0.9, 203.0.113.7"}} {
			if w := ask(from, http.MethodGet, "/api/v1/session", "", more...); w.Code != http.StatusForbidden {
				t.Errorf("through the proxy at %s with %v: %d", from, more, w.Code)
			}
		}
	}
	s.Config.TrustedProxies = nil

	// Inside it is as before, also when a name for outside is set.
	s.Config.CanonicalURL = "https://vpn.example.com"
	if w := ask(inside, http.MethodGet, "/login", ""); w.Code >= 400 || strings.Contains(w.Header().Get("Location"), "vpn.example.com") {
		t.Errorf("inside: %d to %q", w.Code, w.Header().Get("Location"))
	}
	if w := ask(inside, http.MethodGet, "/api/v1/session", ""); w.Code != http.StatusOK {
		t.Errorf("the session inside: %d %s", w.Code, w.Body)
	}
	if code, text := turn(inside, "false"); code != http.StatusOK || s.Config.InsideOnly() {
		t.Errorf("switching it off: %d %s", code, text)
	}

	// The way back on the server itself.
	turn(inside, "true")
	if !core.OpenFromEverywhere(s.Config) || s.Config.InsideOnly() || core.OpenFromEverywhere(s.Config) {
		t.Error("no way back")
	}
}
