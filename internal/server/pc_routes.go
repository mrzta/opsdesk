package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/core"
)

// pcBody is the small JSON object a PC sends; anything else is an empty one.
func pcBody(r *http.Request) map[string]any {
	var body map[string]any
	if r.ContentLength >= 0 && r.ContentLength <= 1024 {
		_ = json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&body)
	}
	return body
}

func refuse(w http.ResponseWriter, err error) {
	var known *core.OpError
	if errors.As(err, &known) {
		writeV1Error(w, known.Status, known.Code, known.Message)
		return
	}
	writeV1Error(w, http.StatusInternalServerError, "internal", err.Error())
}

// handlePCJoin is open to anyone with a one-time code, which clients.pc_code makes.
func (s *Server) handlePCJoin(w http.ResponseWriter, r *http.Request) {
	ip, _ := r.Context().Value(ctxClientIP).(string)
	if !s.joins.Allow(ip) {
		w.Header().Set("Retry-After", "600")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, "Too many requests. Try again in a few minutes.")
		return
	}
	body := pcBody(r)
	code, _ := body["code"].(string)
	key, _ := body["public_key"].(string)
	found, err := core.PCJoin(r.Context(), s.opCtx(r), code, key)
	if err != nil {
		refuse(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, found)
}

// pcRoute runs one call for the PC the token belongs to; its name is never taken from the request.
// The gate has checked by now that it is a live manage token from the PC's own address.
func (s *Server) pcRoute(call func(r *http.Request, op core.OpContext, tok *apptokens.Token, key string) (map[string]any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, _ := r.Context().Value(ctxAppToken).(*apptokens.Token)
		if tok == nil || tok.Device == "" {
			writeV1Error(w, http.StatusForbidden, "forbidden", "This token does not belong to a PC.")
			return
		}
		key, _ := pcBody(r)["public_key"].(string)
		found, err := call(r, s.opCtx(r), tok, key)
		if err != nil {
			refuse(w, err)
			return
		}
		writeJSON(w, http.StatusOK, found)
	}
}

func pcSettings(r *http.Request, op core.OpContext, tok *apptokens.Token, _ string) (map[string]any, error) {
	found, err := core.PCSettings(r.Context(), op, tok.Device)
	return map[string]any{"settings": found}, err
}

func pcPrepare(r *http.Request, op core.OpContext, tok *apptokens.Token, key string) (map[string]any, error) {
	found, err := core.PCPrepare(r.Context(), op, tok.Device, key)
	return map[string]any{"settings": found}, err
}

func pcConfirm(r *http.Request, op core.OpContext, tok *apptokens.Token, key string) (map[string]any, error) {
	return map[string]any{"ok": true}, core.PCConfirm(r.Context(), op, tok.Device, key, tok.ID)
}
