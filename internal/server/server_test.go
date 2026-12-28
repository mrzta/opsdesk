package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	return json.Marshal(s.status)
}

func (s stubHelper) JSON(ctx context.Context, dst any, argv ...string) error {
	raw, err := s.Call(ctx, argv, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func TestHealthAndV1Endpoints(t *testing.T) {
	peers := 2
	fwd := true
	srv := New(
		config.Config{Version: "3.3.0"},
		stubHelper{status: core.HelperStatus{
			Active: "active", Unit: "wg-quick@wg0", Interface: "up", Port: 51820, PeerCount: &peers, IPForward: &fwd,
		}},
	)
	srv.Now = func() time.Time { return time.Unix(1700000000, 0) }
	h := srv.Handler()

	// GET /api/health
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/health status = %d", rec.Code)
	}
	var healthResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &healthResp); err != nil {
		t.Fatal(err)
	}
	if healthResp["state"] != "ok" || healthResp["version"] != "3.3.0" || healthResp["time"] != float64(1700000000) {
		t.Fatalf("unexpected /api/health body: %v", healthResp)
	}

	// GET /api/v1 lists migrated operations
	req = httptest.NewRequest(http.MethodGet, "/api/v1", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1 status = %d", rec.Code)
	}
	var idx struct {
		OK  bool        `json:"ok"`
		Ops []core.Spec `json:"ops"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &idx); err != nil {
		t.Fatal(err)
	}
	if !idx.OK || len(idx.Ops) < 10 {
		t.Fatalf("expected >= 10 migrated ops, got %d", len(idx.Ops))
	}

	// GET /api/v1/stream?once=1 emits ready SSE event
	req = httptest.NewRequest(http.MethodGet, "/api/v1/stream?once=1", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/event-stream" {
		t.Fatalf("unexpected SSE response: status=%d type=%q", rec.Code, rec.Header().Get("Content-Type"))
	}

	// GET /api/v1/ops/health.status
	req = httptest.NewRequest(http.MethodGet, "/api/v1/ops/health.status", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1/ops/health.status status = %d", rec.Code)
	}

	// GET /api/v1/ops/server.status
	req = httptest.NewRequest(http.MethodGet, "/api/v1/ops/server.status", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1/ops/server.status status = %d", rec.Code)
	}

	// Unknown op without upstream -> 404
	req = httptest.NewRequest(http.MethodGet, "/api/v1/ops/does.not.exist", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown op status = %d, want 404", rec.Code)
	}
}

func TestPythonUpstreamProxyFallback(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"proxied": r.URL.Path})
	}))
	defer upstream.Close()

	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	srv := New(config.Config{Version: "3.3.0"}, stubHelper{})
	srv.PythonUpstream = u
	h := srv.Handler()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/ops/unmigrated.op", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("proxied op status = %d", rec.Code)
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["proxied"] != "/api/v1/ops/unmigrated.op" {
		t.Fatalf("unexpected proxy response: %v", resp)
	}
}
