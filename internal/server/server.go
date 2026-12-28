// Package server exposes the Go HTTP API matching opsdesk/web/blueprints.
// When PythonUpstream is set, unmigrated routes and /api/v1/ops/* operations
// transparently proxy to the Python server (strangler-fig migration).
package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/helper"
)

const apiV1Version = 1

// Server serves the migrated OpsDesk HTTP endpoints.
type Server struct {
	Config         config.Config
	Helper         helper.Client
	Registry       *core.Registry
	Now            func() time.Time
	PythonUpstream *url.URL
}

// New constructs a Server with all currently migrated core operations registered.
func New(cfg config.Config, hc helper.Client) *Server {
	reg := core.NewRegistry()
	core.RegisterHealth(reg)
	core.RegisterServer(reg)
	core.RegisterClients(reg)
	core.RegisterAlerts(reg)
	core.RegisterDNS(reg)

	if hc != nil {
		if _, alreadyCached := hc.(*helper.CachedClient); !alreadyCached {
			hc = helper.NewCachedClient(hc)
		}
	}
	return &Server{
		Config:   cfg,
		Helper:   hc,
		Registry: reg,
		Now:      time.Now,
	}
}

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler {
	var proxy *httputil.ReverseProxy
	if s.PythonUpstream != nil {
		proxy = httputil.NewSingleHostReverseProxy(s.PythonUpstream)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/v1", s.handleV1Index)
	mux.HandleFunc("GET /api/v1/stream", s.handleV1Stream)
	mux.HandleFunc("GET /api/v1/ops/{opID}", s.handleV1GetOp(proxy))
	mux.HandleFunc("POST /api/v1/ops/{opID}", s.handleV1PostOp(proxy))
	if proxy != nil {
		mux.Handle("/", proxy)
	}
	return mux
}

func (s *Server) handleV1Stream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeV1Error(w, http.StatusInternalServerError, "stream_unsupported", "streaming is not supported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	now := s.Now
	if now == nil {
		now = time.Now
	}
	payload, _ := json.Marshal(map[string]any{
		"version": s.Config.Version,
		"time":    now().Unix(),
	})
	_, _ = io.WriteString(w, "event: ready\ndata: "+string(payload)+"\n\n")
	flusher.Flush()

	if r.URL.Query().Get("once") == "1" {
		return
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case t := <-ticker.C:
			ping, _ := json.Marshal(map[string]any{"time": t.Unix()})
			_, err := io.WriteString(w, "event: ping\ndata: "+string(ping)+"\n\n")
			if err != nil {
				return
			}
			flusher.Flush()
		}
	}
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

func (s *Server) handleV1GetOp(proxy *httputil.ReverseProxy) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		opID := r.PathValue("opID")
		spec, ok := s.Registry.Get(opID)
		if !ok {
			if proxy != nil {
				proxy.ServeHTTP(w, r)
				return
			}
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
}

func (s *Server) handleV1PostOp(proxy *httputil.ReverseProxy) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		opID := r.PathValue("opID")
		if _, ok := s.Registry.Get(opID); !ok {
			if proxy != nil {
				proxy.ServeHTTP(w, r)
				return
			}
			writeV1Error(w, http.StatusNotFound, "not_found", "unknown operation: "+opID)
			return
		}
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
