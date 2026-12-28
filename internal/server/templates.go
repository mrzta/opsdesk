package server

import (
	"bytes"
	"html/template"
	"net/http"

	"github.com/mrzta/opsdesk/internal/brand"
)

const baseHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="dark">
<meta name="theme-color" content="#14110e">
<meta name="robots" content="noindex, nofollow">
<title>{{block "title" .}}Start{{end}} · {{.AppName}} · {{.Hostname}}</title>
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" href="/static/icon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/static/icon-180.png">
<link rel="stylesheet" href="/static/site.css">
{{block "scripts" .}}{{end}}
</head>
<body>
<main>
{{block "body" .}}{{end}}
</main>
</body>
</html>`

const loginHTML = `{{define "title"}}Sign in{{end}}
{{define "scripts"}}{{if .Passkeys}}<script src="/static/login.js" defer></script>{{end}}{{end}}
{{define "body"}}
<h1>Sign in to {{.AppName}}</h1>
<p>Your own private VPN</p>
<p class="muted">{{.Hostname}}</p>
{{if .NoAdmin}}<p class="error" role="alert">No admin account yet. Open the setup link printed by <code>docker compose logs opsdesk</code>, or run <code>docker exec opsdesk opsdesk-vpn-passwd</code>.</p>{{end}}
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
{{if .Passkeys}}
<button id="passkey-signin" type="button" class="passkey-button" hidden data-next="{{.Next}}">Sign in with a passkey</button>
<p id="passkey-error" class="error" role="alert" hidden></p>
<div class="or-line" aria-hidden="true"><span>or</span></div>
{{end}}
<form method="post">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <label>User name
    <input name="username" autocomplete="username" autocapitalize="off" spellcheck="false" required{{if not .Passkeys}} autofocus{{end}}></label>
  <label>Password
    <input name="password" type="password" autocomplete="current-password" required></label>
  <button{{if .Passkeys}} class="secondary"{{end}}>Sign in</button>
</form>
{{if .PasskeysAt}}<p class="muted">Have a passkey? It works at <a href="{{.PasskeysAt}}/login">{{.PasskeysAt}}</a>.</p>{{end}}
{{end}}`

const login2FAHTML = `{{define "title"}}Two-factor code{{end}}
{{define "body"}}
<h1>Two-factor code</h1>
<p class="muted">Enter the 6-digit code from your authenticator app, or one of your recovery codes.</p>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
<form method="post" action="/login/2fa">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <label>Code
    <input name="code" autocomplete="one-time-code" autocapitalize="off" spellcheck="false" maxlength="32" required autofocus></label>
  <button>Verify</button>
</form>
<p><a href="/login">Back to the password</a></p>
{{end}}`

const firstRunHTML = `{{define "title"}}Welcome{{end}}
{{define "body"}}
<h1>Welcome to {{.AppName}}</h1>
<p>Your own private VPN</p>
<p class="muted">{{.Hostname}}</p>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
{{if .Valid}}
<p>Create the admin account you'll use to sign in.</p>
<form method="post">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <input type="hidden" name="token" value="{{.Token}}">
  <label>User name
    <input name="username" value="{{if .User}}{{.User}}{{else}}admin{{end}}" autocomplete="username" autocapitalize="off" spellcheck="false" required pattern="[A-Za-z0-9_.\-]{1,32}" maxlength="32"></label>
  <label>Password
    <input name="password" type="password" autocomplete="new-password" required minlength="10" autofocus></label>
  <label>Password again
    <input name="confirm" type="password" autocomplete="new-password" required minlength="10"></label>
  <p class="muted">At least 10 characters. You can change it later with <code>docker exec opsdesk opsdesk-vpn-passwd</code>.</p>
  <button>Create account</button>
</form>
{{else}}
<p>To set up this server, open the link printed by the setup command in the container log. To print it again, run:</p>
<p><code>docker compose logs opsdesk</code></p>
{{end}}
{{end}}`

const noticeHTML = `{{define "title"}}{{.Title}}{{end}}
{{define "body"}}
<h1>{{.Title}}</h1>
<p>{{.Message}}</p>
{{if .Submit}}
<form method="post">
  {{if .CSRF}}<input type="hidden" name="csrf" value="{{.CSRF}}">{{end}}
  <button>{{.Submit}}</button>
</form>
{{end}}
{{if .Note}}<p class="muted">{{.Note}}</p>{{end}}
{{if .Home}}<p><a href="/">Open OpsDesk</a></p>{{end}}
{{end}}`

type pageData struct {
	AppName    string
	Hostname   string
	CSRF       string
	Title      string
	Message    string
	Submit     string
	Note       string
	Home       bool
	Error      string
	Stale      bool
	Valid      bool
	Token      string
	User       string
	NoAdmin    bool
	SetupReady bool
	Passkeys   bool
	PasskeysAt string
	Next       string
}

var pageTemplates = map[string]*template.Template{
	"login.html":     template.Must(template.Must(template.New("base").Parse(baseHTML)).Parse(loginHTML)),
	"login_2fa.html": template.Must(template.Must(template.New("base").Parse(baseHTML)).Parse(login2FAHTML)),
	"first_run.html": template.Must(template.Must(template.New("base").Parse(baseHTML)).Parse(firstRunHTML)),
	"notice.html":    template.Must(template.Must(template.New("base").Parse(baseHTML)).Parse(noticeHTML)),
}

func (s *Server) renderTemplate(w http.ResponseWriter, name string, status int, data pageData) {
	if data.AppName == "" {
		data.AppName = brand.DefaultAppName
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
	if err := tmpl.ExecuteTemplate(&buf, "base", data); err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
