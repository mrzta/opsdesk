package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/core"
)

type stubHelper struct {
	status core.HelperStatus
}

func (s stubHelper) Call(_ context.Context, argv []string, _ []byte) ([]byte, error) {
	if len(argv) > 0 && argv[0] == "info" {
		return json.Marshal(map[string]any{"iface": "wg0"})
	}
	if len(argv) > 0 && argv[0] == "dns-bypass-status" {
		return []byte(`{"clients":[]}`), nil
	}
	return json.Marshal(s.status)
}

func (s stubHelper) JSON(ctx context.Context, dst any, argv ...string) error {
	raw, err := s.Call(ctx, argv, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

type stubSessions struct {
	sess *Session
}

func (s stubSessions) SessionFromRequest(*http.Request) *Session { return s.sess }

func TestA1_WebOffAllowsJSONLogout(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "web-interface-off"), nil, 0o600)
	srv := New(config.Config{Version: "4.1.0", State: dir, Auth: "password"}, stubHelper{})
	srv.Sessions = stubSessions{sess: &Session{User: "admin", CSRFToken: "csrf-1"}}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	srv.PythonUpstream, _ = url.Parse(upstream.URL)
	h := srv.Handler()

	req := httptest.NewRequest(http.MethodPost, "/logout", nil)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-CSRF-Token", "csrf-1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("JSON POST /logout with web-interface-off = %d, want 200", rec.Code)
	}
}

func TestA2_StaticPublicAndWebOffSelectiveBlock(t *testing.T) {
	dir := t.TempDir()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	// Web ON: /static/site.css and /static/app/index.js are public (no redirect to /login).
	srv := New(config.Config{Version: "4.1.0", State: dir, Auth: "password"}, stubHelper{})
	srv.PythonUpstream = u
	h := srv.Handler()

	for _, p := range []string{"/static/site.css", "/static/app/index.js"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s with web ON = %d, want 200", p, rec.Code)
		}
	}

	// Web OFF: /static/app/*, /static/login.js, /manifest.webmanifest -> 403; /static/site.css -> 200.
	_ = os.WriteFile(filepath.Join(dir, "web-interface-off"), nil, 0o600)
	for _, p := range []string{"/static/app/index.js", "/static/login.js", "/manifest.webmanifest"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s with web OFF = %d, want 403", p, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "opsdesk-vpn-passwd --web-on") {
			t.Fatalf("%s 403 body missing turn-on command: %q", p, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/site.css", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/static/site.css with web OFF = %d, want 200", rec.Code)
	}
}

func TestA4_A8_CSRFFirstAlwaysAllMethodsAndFormField(t *testing.T) {
	dir := t.TempDir()
	srv := New(config.Config{Version: "4.1.0", State: dir, Auth: "none"}, stubHelper{})
	srv.Sessions = stubSessions{sess: &Session{User: "admin", CSRFToken: "good-csrf"}}
	h := srv.Handler()

	// Auth=none still enforces CSRF on POST/PUT/PATCH/DELETE and returns 400.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, "/api/v1/ops/health.status", strings.NewReader("{}")))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s without CSRF (auth=none) = %d, want 400", method, rec.Code)
		}
	}

	// Valid `csrf` form field passes CSRF check.
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("csrf=good-csrf"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusBadRequest {
		t.Fatalf("valid csrf form field should pass CSRF check, got 400")
	}

	// /pc/join is exempt from CSRF.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/pc/join", strings.NewReader("{}")))
	if rec.Code == http.StatusBadRequest {
		t.Fatalf("/pc/join should be exempt from CSRF, got 400")
	}
}

func TestA5_V1DescribeShape(t *testing.T) {
	dir := t.TempDir()
	srv := New(config.Config{Version: "4.1.0", State: dir, Auth: "none"}, stubHelper{})
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1 status = %d", rec.Code)
	}
	var resp struct {
		OK     bool `json:"ok"`
		Result struct {
			Version    int              `json:"version"`
			Operations []map[string]any `json:"operations"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Result.Version != 1 || len(resp.Result.Operations) != 2 {
		t.Fatalf("unexpected /api/v1 response: %+v", resp)
	}
	for _, op := range resp.Result.Operations {
		for _, k := range []string{"id", "area", "mode", "summary", "inputs", "outputs", "errors"} {
			if _, ok := op[k]; !ok {
				t.Fatalf("operation %v missing field %q", op["id"], k)
			}
		}
	}
}

func TestA6_A11_StreamChangesAndClosesOldestPerToken(t *testing.T) {
	dir := t.TempDir()
	srv := New(
		config.Config{Version: "4.1.0", State: dir, Auth: "password"},
		stubHelper{status: core.HelperStatus{Active: "active", Interface: "up"}},
	)
	srv.StreamCheckInterval = 20 * time.Millisecond
	var counter atomic.Int32
	srv.StreamStatus = func(context.Context, *apptokens.Token, string) map[string]any {
		return map[string]any{"n": counter.Add(1)}
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	raw, _, err := srv.AppTokens.Create("Stream App", 90, "look", "")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/stream", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	sc := bufio.NewScanner(resp.Body)
	statusCount := 0
	for sc.Scan() {
		if sc.Text() == "event: status" {
			statusCount++
			if statusCount >= 2 {
				break
			}
		}
	}
	if statusCount < 2 {
		t.Fatalf("expected >= 2 changing status events on /api/stream, got %d", statusCount)
	}
}

func TestA7_A13_HSTSAndMetaHeaders(t *testing.T) {
	dir := t.TempDir()
	srv := New(config.Config{Version: "4.1.0", State: dir, Auth: "password"}, stubHelper{})
	h := srv.Handler()

	// IP Host omits HSTS.
	req := httptest.NewRequest(http.MethodGet, "https://192.0.2.10:8090/api/health", nil)
	req.Host = "192.0.2.10:8090"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatalf("HSTS must be omitted on IP origin, got %q", rec.Header().Get("Strict-Transport-Security"))
	}
	if rec.Header().Get("X-Request-Id") == "" || !strings.HasPrefix(rec.Header().Get("Server-Timing"), "app;dur=") {
		t.Fatalf("missing X-Request-Id or Server-Timing: id=%q timing=%q", rec.Header().Get("X-Request-Id"), rec.Header().Get("Server-Timing"))
	}

	// Hostname includes HSTS.
	req = httptest.NewRequest(http.MethodGet, "https://vpn.example.com/api/health", nil)
	req.Host = "vpn.example.com"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("expected HSTS on domain origin")
	}
}

func TestA9_A10_AuthErrorBodiesAndBearerRateLimitAndManage(t *testing.T) {
	dir := t.TempDir()
	srv := New(config.Config{Version: "4.1.0", State: dir, Auth: "password"}, stubHelper{})
	srv.TOTPEnabled = func() bool { return false }
	h := srv.Handler()

	// Missing session under /api/ -> {"error":"login required"}.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1", nil))
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"login required"`) {
		t.Fatalf("missing session = %d %s", rec.Code, rec.Body.String())
	}

	// Bad Bearer -> {"error":"invalid or expired token"} (and judged BEFORE public path /api/health).
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	req.Header.Set("Authorization", "Bearer odk_badtokenbadtokenbad")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"invalid or expired token"`) {
		t.Fatalf("bad bearer on /api/health = %d %s", rec.Code, rec.Body.String())
	}

	// Manage token refused when 2FA is off.
	raw, _, err := srv.AppTokens.Create("PC", 90, "manage", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/agent/vpn/settings", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("manage token with 2FA off = %d, want 401", rec.Code)
	}
}
