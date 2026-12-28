package server

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/invites"
)

// The public pages of a one-time link. Chat apps open links to show a preview, so GET /i/<token> gives nothing
// away and uses nothing up; POST /i/<token>/open does, and lets this browser fetch the profile for ten minutes.

// run executes an operation for a route of the server's own.
func (s *Server) run(r *http.Request, id string, input map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	found, err := s.Registry.Execute(r.Context(), id, s.opCtx(r), raw)
	out, _ := found.(map[string]any)
	return out, err
}

func statusOf(err error) int {
	var known *core.OpError
	if errors.As(err, &known) && known.Status != 0 {
		return known.Status
	}
	return http.StatusInternalServerError
}

// inviteAllowed is thirty requests in ten minutes for each address. Nobody can guess a token; this only keeps
// the log quiet when someone tries.
func (s *Server) inviteAllowed(w http.ResponseWriter, r *http.Request) bool {
	ip, _ := r.Context().Value(ctxClientIP).(string)
	if s.opens.Allow(ip) {
		return true
	}
	w.Header().Set("Retry-After", "600")
	s.renderTemplate(w, "invite.html", http.StatusTooManyRequests, pageData{Message: "Too many requests. Try again in a few minutes."})
	return false
}

func (s *Server) invitePage(w http.ResponseWriter, r *http.Request, sd *auth.SessionData, found map[string]any, granted bool) {
	client, _ := found["client"].(string)
	data := pageData{Token: r.PathValue("token"), Client: client, Granted: granted}
	if !granted {
		switch found["state"] {
		case "used":
			data.Message = "This link has already been used. Ask for a new one."
		case "expired":
			data.Message = "This link has expired. Ask for a new one."
		case "revoked":
			data.Message = "This link has been revoked. Ask for a new one."
		default:
			data.CSRF = s.ensureCSRF(w, r, sd)
		}
	}
	s.renderTemplate(w, "invite.html", http.StatusOK, data)
}

func (s *Server) handleInvitePage(w http.ResponseWriter, r *http.Request) {
	if !s.inviteAllowed(w, r) {
		return
	}
	found, err := s.run(r, "invites.lookup", map[string]any{"token": r.PathValue("token")})
	if err != nil {
		s.httpError(w, r.URL.Path, statusOf(err), "")
		return
	}
	sd := s.readCookieSession(r)
	id, _ := found["invite_id"].(string)
	at := sd.Grants[id]
	age := s.nowSeconds() - at
	s.invitePage(w, r, &sd, found, found["state"] == "used" && at != 0 && age >= 0 && age <= invites.GrantSecs)
}

func (s *Server) handleInviteOpen(w http.ResponseWriter, r *http.Request) {
	if !s.inviteAllowed(w, r) {
		return
	}
	found, err := s.run(r, "invites.open", map[string]any{"token": r.PathValue("token"), "user_agent": r.UserAgent()})
	if err != nil {
		s.httpError(w, r.URL.Path, statusOf(err), "")
		return
	}
	sd := s.readCookieSession(r)
	granted, _ := found["granted"].(bool)
	if granted {
		grants := map[string]int64{}
		for id, at := range sd.Grants {
			if s.nowSeconds()-at <= invites.GrantSecs {
				grants[id] = at
			}
		}
		id, _ := found["invite_id"].(string)
		grants[id], _ = found["granted_at"].(int64)
		sd.Grants = grants
		s.CookieCodec.WriteCookie(w, sd)
	}
	s.invitePage(w, r, &sd, found, granted)
}

// inviteProfile is the profile for a browser that opened the link, or nil once the refusal is written.
func (s *Server) inviteProfile(w http.ResponseWriter, r *http.Request, logAs string) map[string]any {
	if !s.inviteAllowed(w, r) {
		return nil
	}
	token := r.PathValue("token")
	found, err := s.run(r, "invites.lookup", map[string]any{"token": token})
	if err == nil {
		id, _ := found["invite_id"].(string)
		found, err = s.run(r, "invites.get_config", map[string]any{
			"token": token, "granted_at": s.readCookieSession(r).Grants[id], "log_as": logAs,
		})
	}
	if err != nil {
		s.httpError(w, r.URL.Path, statusOf(err), "")
		return nil
	}
	return found
}

func (s *Server) handleInviteQR(w http.ResponseWriter, r *http.Request) {
	found := s.inviteProfile(w, r, "")
	if found == nil {
		return
	}
	config, _ := found["config"].(string)
	svg := core.QRCode(config)
	if svg == nil {
		s.httpError(w, r.URL.Path, http.StatusInternalServerError, "")
		return
	}
	writeSVG(w, svg)
}

func (s *Server) handleInviteDownload(w http.ResponseWriter, r *http.Request) {
	found := s.inviteProfile(w, r, "invite_download")
	if found == nil {
		return
	}
	client, _ := found["client"].(string)
	writeProfile(w, found, `attachment; filename="`+client+`.conf"`)
}

func writeSVG(w http.ResponseWriter, svg []byte) {
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	_, _ = w.Write(svg)
}

func writeProfile(w http.ResponseWriter, found map[string]any, disposition string) {
	config, _ := found["config"].(string)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", disposition)
	_, _ = w.Write([]byte(config))
}

// A device's own files, for whoever is signed in.

func (s *Server) handleClientQR(w http.ResponseWriter, r *http.Request) {
	found, err := s.run(r, "clients.get_config", map[string]any{"name": r.PathValue("name"), "log_as": "qr"})
	if err != nil {
		refuse(w, err)
		return
	}
	config, _ := found["config"].(string)
	svg := core.QRCode(config)
	if svg == nil {
		writeV1Error(w, http.StatusInternalServerError, "qr_failed", "The QR code could not be made.")
		return
	}
	writeSVG(w, svg)
}

func (s *Server) handleClientConfig(w http.ResponseWriter, r *http.Request) {
	found, err := s.run(r, "clients.get_config", map[string]any{"name": r.PathValue("name"), "log_as": "download"})
	if err != nil {
		refuse(w, err)
		return
	}
	name, _ := found["name"].(string)
	writeProfile(w, found, attachment(name+".conf"))
}
