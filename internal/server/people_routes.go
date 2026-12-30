package server

import (
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"strconv"

	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/logs"
	"github.com/mrzta/opsdesk/internal/people"
)

// Signing in to the apps, in two steps (internal/people): it is open to anyone, and gives a device's settings, never a session.

func personBody(r *http.Request) (in struct{ Name, Nonce, Bound, ID, Proof, Device, Machine, Key string }) {
	_ = json.NewDecoder(r.Body).Decode(&in) // what is none is refused as a wrong password is
	return in
}

const wrongPerson = "Wrong name or password. The admin's own account only works on the web page."

func (s *Server) handlePersonHello(w http.ResponseWriter, r *http.Request) {
	if !s.hellos.Allow(clientIP(r)) {
		w.Header().Set("Retry-After", "600")
		writeV1Error(w, http.StatusTooManyRequests, "rate_limited", "Too many tries. Try again in ten minutes.")
		return
	}
	in := personBody(r)
	bound := "trusted"
	if in.Bound != bound { // the app saw a certificate that nobody vouches for: then it has to be this server's own
		bound = s.opCtx(r).CertHash()
	}
	h, err := s.People.Begin(in.Name, in.Nonce, bound)
	if err != nil {
		writeV1Error(w, http.StatusBadRequest, "invalid_input", "That is not a sign-in.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": h})
}

// handlePersonJoin takes the link of an invitation from an app, pasted or scanned. That is all the app needs.
func (s *Server) handlePersonJoin(w http.ResponseWriter, r *http.Request) {
	if !s.opens.Allow(clientIP(r)) {
		w.Header().Set("Retry-After", "600")
		writeV1Error(w, http.StatusTooManyRequests, "rate_limited", "Too many tries. Try again in ten minutes.")
		return
	}
	var in struct{ Token, Device, Machine, Key string }
	_ = json.NewDecoder(r.Body).Decode(&in) // what is none has no token, and is not found
	found, err := core.Join(r.Context(), s.opCtx(r), in.Token, in.Device, logs.Cut(in.Machine, 100), in.Key, r.UserAgent())
	if err != nil {
		refuse(w, err)
		return
	}
	s.Fresh()
	writeResult(w, found)
}

func (s *Server) handlePersonLogin(w http.ResponseWriter, r *http.Request) {
	in, op := personBody(r), s.opCtx(r)
	from, whom := "person:"+op.CallerIP, "person-name:"+people.Name(in.Name)
	refused := func(wait int, first bool) {
		if first {
			op.Log("person_login", "rate-limited")
		}
		w.Header().Set("Retry-After", strconv.Itoa(wait))
		writeV1Error(w, http.StatusTooManyRequests, "rate_limited", "Too many wrong tries. Try again in "+auth.WaitText(wait)+".")
	}
	if wait, first := s.Auth.Limiter.Try(from); wait > 0 {
		refused(wait, first)
		return
	}
	if wait, first := s.names.Try(whom); wait > 0 {
		s.Auth.Limiter.Undo(from)
		refused(wait, first)
		return
	}
	proof, _ := base64.StdEncoding.DecodeString(in.Proof)
	p, own := s.People.Finish(in.ID, proof)
	if p == nil || p.Name != people.Name(in.Name) {
		op.Log("person_login", "failed")
		writeV1Error(w, http.StatusForbidden, "wrong_login", wrongPerson)
		return
	}
	s.Auth.Limiter.Reset(from)
	s.names.Reset(whom)
	found, err := core.PersonDevice(r.Context(), op, p, in.Device, logs.Cut(in.Machine, 100), in.Key)
	if err != nil {
		log.Printf("no device for %s: %v", p.Name, err)
		refuse(w, err)
		return
	}
	found["proof"] = base64.StdEncoding.EncodeToString(own)
	s.Fresh()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": found})
}
