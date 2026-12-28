package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestFailClosedGateAndV1Shape(t *testing.T) {
	dir := t.TempDir()
	peers := 2
	fwd := true
	srv := New(
		config.Config{Version: "4.1.0", State: dir, Auth: "password"},
		stubHelper{status: core.HelperStatus{
			Active: "active", Unit: "wg-quick@wg0", Interface: "up", Port: 51820, PeerCount: &peers, IPForward: &fwd,
		}},
	)
	srv.Now = func() time.Time { return time.Unix(1700000000, 0) }
	h := srv.Handler()

	// /api/health is always public.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/health status = %d, want 200", rec.Code)
	}

	// Unauthenticated /api/v1 MUST fail closed with 401.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/v1 status = %d, want 401", rec.Code)
	}

	// Unauthenticated browser GET /app redirects to /login.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/app", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("unauthenticated /app = %d loc=%q, want 302 /login", rec.Code, rec.Header().Get("Location"))
	}

	// With a valid session, /api/v1 returns {ok: true, result: {version, operations}}.
	srv.Sessions = stubSessions{sess: &Session{User: "admin", CSRFToken: "tok-csrf"}}
	h = srv.Handler()

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated /api/v1 status = %d", rec.Code)
	}
	var idx struct {
		OK     bool `json:"ok"`
		Result struct {
			Version    int         `json:"version"`
			Operations []core.Spec `json:"operations"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &idx); err != nil {
		t.Fatal(err)
	}
	if !idx.OK || idx.Result.Version != 1 || len(idx.Result.Operations) != 2 {
		t.Fatalf("expected exactly 2 real ops (clients.list, health.status), got %+v", idx)
	}

	// Session POST without CSRF token must return 403.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/ops/health.status", strings.NewReader("{}")))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST without CSRF status = %d, want 403", rec.Code)
	}

	// /api/stream is app-token only -> 404 for browser session.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/stream?once=1", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("/api/stream with session status = %d, want 404", rec.Code)
	}
}

func TestAppTokenAllowlistAndStream(t *testing.T) {
	dir := t.TempDir()
	srv := New(
		config.Config{Version: "4.1.0", State: dir, Auth: "password"},
		stubHelper{status: core.HelperStatus{Active: "active", Unit: "wg-quick@wg0", Interface: "up"}},
	)
	srv.Sessions = stubSessions{sess: &Session{User: "admin", CSRFToken: "tok-csrf"}}

	raw, _, err := srv.AppTokens.Create("Laptop App", 90, "look", "")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Invalid Bearer MUST return 401 and NOT fall back to the session cookie.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ops/clients.list", nil)
	req.Header.Set("Authorization", "Bearer odk_invalidinvalidinvalid")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad bearer status = %d, want 401", rec.Code)
	}

	// Valid Bearer token may NOT read clients.list -> 403.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/ops/clients.list", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("app token clients.list status = %d, want 403", rec.Code)
	}

	// Valid Bearer token CAN read /api/stream with status event.
	req = httptest.NewRequest(http.MethodGet, "/api/stream?once=1", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/event-stream" {
		t.Fatalf("app token /api/stream = %d type=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if !strings.Contains(rec.Body.String(), "event: status") {
		t.Fatalf("expected status event in stream, got %q", rec.Body.String())
	}
}

func TestWebInterfaceSwitchAndProxyFallback(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "web-interface-off"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"proxied": r.URL.Path})
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	srv := New(config.Config{Version: "4.1.0", State: dir, Auth: "password"}, stubHelper{})
	srv.PythonUpstream = u
	h := srv.Handler()

	// Browser HTML /login is blocked (403) when web-interface-off exists.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("browser /login with web-interface-off = %d, want 403", rec.Code)
	}

	// JSON sign-in from the Windows/Android apps stays allowed.
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.Header.Set("Accept", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("JSON /login with web-interface-off = %d, want 200", rec.Code)
	}
}
