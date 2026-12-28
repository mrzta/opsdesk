// Package server exposes the Go HTTP API matching opsdesk/web/blueprints.
package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/helper"
)

const apiV1Version = 1

// Server serves the migrated OpsDesk HTTP endpoints.
type Server struct {
	Config   config.Config
	Helper   helper.Client
	Registry *core.Registry
	Now      func() time.Time
}

// New constructs a Server with the currently migrated core operations registered.
func New(cfg config.Config, hc helper.Client) *Server {
	reg := core.NewRegistry()
	core.RegisterHealth(reg)
	return &Server{
		Config:   cfg,
		Helper:   hc,
		Registry: reg,
		Now:      time.Now,
	}
}

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/v1", s.handleV1Index)
	mux.HandleFunc("GET /api/v1/ops/{opID}", s.handleV1GetOp)
	mux.HandleFunc("POST /api/v1/ops/{opID}", s.handleV1PostOp)
	return mux
}

func (s *Server) opCtx() core.OpContext {
	return core.OpContext{
		Config: s.Config,
		Helper: s.Helper,
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	res := core.HealthStatus(r.Context(), s.opCtx())
	now := s.Now
	if now == nil {
		now = time.Now
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"state":   res.State,
		"label":   res.Label,
		"detail":  res.Detail,
		"version": s.Config.Version,
		"time":    now().Unix(),
	})
}

func (s *Server) handleV1Index(w http.ResponseWriter, _ *http.Request) {
	specs := s.Registry.List()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"version": apiV1Version,
		"ops":     specs,
	})
}

func (s *Server) handleV1GetOp(w http.ResponseWriter, r *http.Request) {
	opID := r.PathValue("opID")
	spec, ok := s.Registry.Get(opID)
	if !ok {
		writeV1Error(w, http.StatusNotFound, "not_found", "unknown operation: "+opID)
		return
	}
	if spec.Mode != core.ModeRead {
		writeV1Error(w, http.StatusMethodNotAllowed, "method_not_allowed", opID+" requires POST")
		return
	}
	q := r.URL.Query()
	m := make(map[string]any, len(q))
	for k, vals := range q {
		if len(vals) == 1 {
			m[k] = vals[0]
		} else {
			m[k] = vals
		}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		writeV1Error(w, http.StatusBadRequest, "bad_input", err.Error())
		return
	}
	s.execAndWrite(w, r, opID, raw)
}

func (s *Server) handleV1PostOp(w http.ResponseWriter, r *http.Request) {
	opID := r.PathValue("opID")
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeV1Error(w, http.StatusBadRequest, "bad_input", err.Error())
		return
	}
	if strings.TrimSpace(string(raw)) == "" {
		raw = []byte(`{}`)
	}
	if !json.Valid(raw) {
		writeV1Error(w, http.StatusBadRequest, "bad_input", "body must be valid JSON")
		return
	}
	s.execAndWrite(w, r, opID, raw)
}

func (s *Server) execAndWrite(w http.ResponseWriter, r *http.Request, opID string, raw json.RawMessage) {
	result, err := s.Registry.Execute(r.Context(), opID, s.opCtx(), raw)
	if err != nil {
		if opErr, ok := err.(*core.OpError); ok {
			status := opErr.Status
			if status == 0 {
				status = http.StatusBadRequest
			}
			writeV1Error(w, status, opErr.Code, opErr.Message)
			return
		}
		writeV1Error(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": result,
	})
}

func writeV1Error(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"ok": false,
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
