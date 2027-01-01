package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/invites"
	"github.com/mrzta/opsdesk/internal/jsonstate"
	"github.com/mrzta/opsdesk/internal/proxy"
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
	return jsonstate.Map(found), err
}

// link runs such an operation about the link of this request, or answers the request: thirty requests in ten minutes
// for each address. Nobody can guess a token; this only keeps the log quiet when someone tries.
func (s *Server) link(w http.ResponseWriter, r *http.Request, id string, input map[string]any) map[string]any {
	if id != "invites.get_config" && !s.opens.Allow(clientIP(r)) {
		w.Header().Set("Retry-After", "600")
		s.renderTemplate(w, "invite.html", http.StatusTooManyRequests, pageData{Message: "Too many requests. Try again in a few minutes."})
		return nil
	}
	input["token"] = r.PathValue("token")
	found, err := s.run(r, id, input)
	if err == nil {
		return found
	}
	status := http.StatusInternalServerError
	var known *core.OpError
	if errors.As(err, &known) {
		status = known.Status
	}
	s.httpError(w, r.URL.Path, status, "")
	return nil
}

func (s *Server) invitePage(w http.ResponseWriter, r *http.Request, sd auth.SessionData, found map[string]any, granted bool) {
	data := pageData{
		Token: r.PathValue("token"), Client: jsonstate.Text(found["client"]), Granted: granted,
		Person: jsonstate.Text(found["person"]), Password: jsonstate.Text(found["password"]),
	}
	at := ""
	if data.Person != "" {
		at = s.opCtx(r).PageAt(r.Context(), proxy.ClientHost(r, s.Config.TrustedProxies))
		_, data.Server, _ = strings.Cut(strings.TrimSuffix(at, ":8090"), "://") // as the apps take it
	}
	if granted && data.Person != "" { // never the password: other programs can see such a link (desktop/internal/desk/invitation reads it)
		data.Join = template.URL("opsdesk://join?" + url.Values{"server": {data.Server}, "name": {data.Person}}.Encode()) //nolint:gosec // all of it is escaped
	}
	if !granted {
		data.Message = map[string]string{
			"used":    "This link has already been used. Ask for a new one.",
			"expired": "This link has expired. Ask for a new one.",
			"revoked": "This link has been revoked. Ask for a new one.",
		}[jsonstate.Text(found["state"])]
	}
	if !granted && data.Message == "" {
		data.CSRF = s.withCSRF(w, sd)
		s.forApps(r, at, &data)
	}
	s.renderTemplate(w, "invite.html", http.StatusOK, data)
}

// forApps is the way of this link into the app of a person: on the phone that shows the page, or as a code for another one.
func (s *Server) forApps(r *http.Request, at string, data *pageData) {
	link, err := s.opCtx(r).LinkOf(at, data.Token)
	if err != nil || data.Person == "" {
		return
	}
	data.Apps = core.AppsPage
	if data.Android = strings.Contains(r.UserAgent(), "Android"); data.Android {
		// With the name of our app in it Android opens no other one, so the link can be in it (Invitation.kt).
		data.InApp = template.URL("intent://invite?" + url.Values{"link": {link}}.Encode() + "#Intent;scheme=opsdesk;package=uk.devops.opsdesk;S.browser_fallback_url=" + //nolint:gosec // all of it is escaped
			url.QueryEscape(core.AppsPage) + ";end")
	} else if svg := core.QRCode(link); svg != nil {
		data.Code = template.URL("data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(svg)) //nolint:gosec // our own picture
	}
}

func (s *Server) handleInvitePage(w http.ResponseWriter, r *http.Request) {
	if found := s.link(w, r, "invites.lookup", map[string]any{}); found != nil {
		sd := s.CookieCodec.ReadRequest(r)
		opened := sd.Grants[jsonstate.Text(found["invite_id"])]
		s.invitePage(w, r, sd, found, found["state"] == "used" && time.Now().Unix()-opened <= invites.GrantSecs)
	}
}

func (s *Server) handleInviteOpen(w http.ResponseWriter, r *http.Request) {
	found := s.link(w, r, "invites.open", map[string]any{"user_agent": r.UserAgent()})
	if found == nil {
		return
	}
	sd := s.CookieCodec.ReadRequest(r)
	granted := found["granted"] == true
	if granted && found["person"] == "" { // the password of a person is on this answer only
		grants := map[string]int64{jsonstate.Text(found["invite_id"]): jsonstate.Int(found["granted_at"])}
		for id, at := range sd.Grants {
			if time.Now().Unix()-at <= invites.GrantSecs {
				grants[id] = at
			}
		}
		sd.Grants = grants
		s.CookieCodec.WriteCookie(w, sd)
	}
	s.invitePage(w, r, sd, found, granted)
}

// inviteProfile is the profile for a browser that opened the link, or nil once the refusal is written.
func (s *Server) inviteProfile(w http.ResponseWriter, r *http.Request, logAs string) map[string]any {
	found := s.link(w, r, "invites.lookup", map[string]any{})
	if found == nil {
		return nil
	}
	opened := s.CookieCodec.ReadRequest(r).Grants[jsonstate.Text(found["invite_id"])]
	return s.link(w, r, "invites.get_config", map[string]any{"granted_at": opened, "log_as": logAs})
}

func (s *Server) handleInviteQR(w http.ResponseWriter, r *http.Request) {
	if found := s.inviteProfile(w, r, ""); found != nil {
		s.writeQR(w, r, found)
	}
}

func (s *Server) handleInviteDownload(w http.ResponseWriter, r *http.Request) {
	if found := s.inviteProfile(w, r, "invite_download"); found != nil {
		writeProfile(w, found, `attachment; filename="`+jsonstate.Text(found["client"])+`.conf"`)
	}
}

func (s *Server) writeQR(w http.ResponseWriter, r *http.Request, found map[string]any) {
	svg := core.QRCode(jsonstate.Text(found["config"]))
	if svg == nil {
		s.httpError(w, r.URL.Path, http.StatusInternalServerError, "The QR code could not be made.")
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	_, _ = w.Write(svg)
}

func writeProfile(w http.ResponseWriter, found map[string]any, disposition string) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", disposition)
	_, _ = w.Write([]byte(jsonstate.Text(found["config"])))
}

// A device's own files, for whoever is signed in.

func (s *Server) handleClientQR(w http.ResponseWriter, r *http.Request) {
	found, err := s.run(r, "clients.get_config", map[string]any{"name": r.PathValue("name"), "log_as": "qr"})
	if err != nil {
		refuse(w, err)
		return
	}
	s.writeQR(w, r, found)
}

func (s *Server) handleClientConfig(w http.ResponseWriter, r *http.Request) {
	found, err := s.run(r, "clients.get_config", map[string]any{"name": r.PathValue("name"), "log_as": "download"})
	if err != nil {
		refuse(w, err)
		return
	}
	writeProfile(w, found, attachment(jsonstate.Text(found["name"])+".conf"))
}
