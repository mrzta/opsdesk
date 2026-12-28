package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/core"
)

type stubHelper struct {
	status core.HelperStatus
}

func (s stubHelper) Call(context.Context, []string, []byte) ([]byte, error) {
	return json.Marshal(s.status)
}

func (s stubHelper) JSON(_ context.Context, dst any, _ ...string) error {
	raw, err := json.Marshal(s.status)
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

	// GET /api/v1
	req = httptest.NewRequest(http.MethodGet, "/api/v1", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1 status = %d", rec.Code)
	}

	// GET /api/v1/ops/health.status
	req = httptest.NewRequest(http.MethodGet, "/api/v1/ops/health.status", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1/ops/health.status status = %d", rec.Code)
	}
	var opResp struct {
		OK     bool              `json:"ok"`
		Result core.HealthResult `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &opResp); err != nil {
		t.Fatal(err)
	}
	if !opResp.OK || opResp.Result.State != "ok" {
		t.Fatalf("unexpected op response: %+v", opResp)
	}

	// Unknown op -> 404
	req = httptest.NewRequest(http.MethodGet, "/api/v1/ops/does.not.exist", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown op status = %d, want 404", rec.Code)
	}
}
