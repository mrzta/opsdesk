package server

import (
	"bytes"
	"embed"
	"html/template"
	"net/http"
)

type pageData struct {
	AppName    string
	Hostname   string
	CSRF       string
	Title      string
	Message    string
	Home       bool
	Error      string
	Stale      bool
	Valid      bool
	Token      string
	User       string
	NoAdmin    bool
	Passkeys   bool
	PasskeysAt string
	Client     string
	Granted    bool
	Person     string
	Password   string
	Server     string
	Join       template.URL
	Android    bool
	InApp      template.URL // gives this link to our app on Android, and to no other one
	Code       template.URL // this link as a picture
	Apps       string
}

//go:embed pages/*.html
var pageFiles embed.FS

var pageTemplates = func() map[string]*template.Template {
	out := map[string]*template.Template{}
	for _, name := range []string{"login", "login_2fa", "first_run", "notice", "invite"} {
		out[name+".html"] = template.Must(template.ParseFS(pageFiles, "pages/base.html", "pages/"+name+".html"))
	}
	return out
}()

func (s *Server) renderTemplate(w http.ResponseWriter, name string, status int, data pageData) {
	if data.AppName == "" {
		data.AppName = "OpsDesk VPN"
	}
	if data.Hostname == "" {
		data.Hostname = s.Config.ServerName
	}
	tmpl, ok := pageTemplates[name]
	if !ok {
		http.Error(w, "template not found", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "base.html", data); err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
