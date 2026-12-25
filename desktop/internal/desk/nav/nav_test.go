package nav

import (
	"testing"

	"wintray/brand"
)

func TestMainFrame(t *testing.T) {
	const server = "https://opsdesk.example.com:8090"
	cases := []struct {
		server string
		target string
		want   Verdict
	}{
		{server, "https://opsdesk.example.com:8090/desktop/", Allow},
		{server, "https://opsdesk.example.com:8090/desktop/assets/index.js", Allow},
		{server, "https://opsdesk.example.com:8090/login", Allow},
		{server, "https://opsdesk.example.com:8090/login/2fa", Allow},
		{server, "https://opsdesk.example.com:8090/login/passkey", Allow},
		{server, "https://opsdesk.example.com:8090/login/passkey/options", Allow},
		{server, "https://opsdesk.example.com:8090/static/site.css", Allow},
		{server, "https://opsdesk.example.com:8090/static/login.js", Allow},
		{server, "https://opsdesk.example.com:8090/manifest.webmanifest", Allow},
		{server, "https://opsdesk.example.com:8090/setup", Allow},
		{server, "https://opsdesk.example.com:8090/app", Desktop},
		{server, "https://opsdesk.example.com:8090/app/", Desktop},
		{server, "https://opsdesk.example.com:8090/app/devices/uk", Desktop},
		{server, "https://opsdesk.example.com:8090/app?x=1", Desktop},
		{server, "https://opsdesk.example.com:8090/api/v1/session", Refuse},
		{server, "https://opsdesk.example.com:8090/", Refuse},
		{server, "https://opsdesk.example.com:8090/desktop", Refuse},
		{server, "http://opsdesk.example.com:8090/login", Refuse},
		{server, "https://opsdesk.example.com/login", Refuse},
		{server, "https://other.example.com:8090/login", Refuse},
		{server, "https://user@opsdesk.example.com:8090/login", Refuse},
		{server, "https://OPSDESK.example.com:8090/login", Allow},
		{server, "https://opsdesk.example.com:443/login", Refuse},
		{"https://opsdesk.example.com", "https://opsdesk.example.com:443/login", Allow},
		{server, "javascript:alert(1)", Refuse},
		{server, "about:blank", Refuse},
		{server, "file:///etc/passwd", Refuse},
		{server, "https://opsdesk.example.com:8090/not-allowed", Refuse},
		{"", StartOrigin + "/", Allow},
		{"", StartOrigin + "/index.html", Allow},
		{"", StartOrigin + "/start.css", Allow},
		{"", StartOrigin + "/start.js", Allow},
		{"", StartOrigin + "/other", Refuse},
		{"", StartOrigin + "/desktop/", Refuse},
		{"", "https://opsdesk.example.com/login", Refuse},
		{server, StartOrigin + "/", Allow},
		{server, "https://start.opsdesk-app:443/", Allow},
		{server, "http://start.opsdesk-app/", Refuse},
	}
	for _, c := range cases {
		if got := MainFrame(c.server, c.target); got != c.want {
			t.Errorf("MainFrame(%q, %q) = %v, want %v", c.server, c.target, got, c.want)
		}
	}
}

func TestNewWindow(t *testing.T) {
	const server = "https://opsdesk.example.com:8090"
	cases := []struct {
		origin string
		target string
		want   bool
	}{
		{server, "https://opsdesk.example.com:8090/app/updates", true},
		{server, "https://opsdesk.example.com:8090/app/devices/uk?x=1", true},
		{server, "https://opsdesk.example.com:8090/desktop/", true},
		{server, "http://opsdesk.example.com:8090/app", false},
		{server, "https://opsdesk.example.com/app", false},
		{server, "https://evil.example/app", false},
		{server, "javascript:alert(1)", false},
		{server, "https://user@opsdesk.example.com:8090/app", false},
		{server, StartOrigin + "/", false},
		{"", "https://opsdesk.example.com:8090/app", false},
	}
	for _, c := range cases {
		if got := NewWindow(c.origin, c.target); got != c.want {
			t.Errorf("NewWindow(%q, %q) = %v, want %v", c.origin, c.target, got, c.want)
		}
	}
}

func TestSameOrigin(t *testing.T) {
	const server = "https://opsdesk.example.com:8090"
	// Links to elsewhere: only after a click, only http(s), never with a user name.
	for target, want := range map[string]bool{
		"https://nvd.nist.gov/vuln/detail/CVE-2026-1": true,
		"http://10.8.0.2:3000/":                       true,
		"https://user:pass@example.com/":              false,
		"https://user@example.com/":                   false,
		"file://host/share/a.exe":                     false,
		"ms-settings://network":                       false,
		"javascript:alert(1)":                         false,
		"mailto:a@example.com":                        false,
		"https:///nohost":                             false,
		StartOrigin + "/":                             false,
	} {
		if got := Outside(server, target, true); got != want {
			t.Errorf("Outside(%q) = %v, want %v", target, got, want)
		}
		if Outside(server, target, false) || Outside("", target, true) {
			t.Errorf("Outside(%q) allowed without a click or a server", target)
		}
	}
	// Downloads the page made itself.
	for raw, want := range map[string]bool{
		"blob:https://opsdesk.example.com:8090/6f1c":      true,
		"blob:https://opsdesk.example.com/6f1c":           false,
		"blob:http://opsdesk.example.com:8090/6f1c":       false,
		"blob:https://evil.example:8090/6f1c":             false,
		"blob:null/6f1c":                                  false,
		"blob:blob:https://opsdesk.example.com:8090/6f1c": false,
		"data:text/plain,x":                               false,
	} {
		if got := PageFile(server, raw); got != want {
			t.Errorf("PageFile(%q) = %v, want %v", raw, got, want)
		}
	}
	for name, want := range map[string]bool{
		`C:\Users\a\Downloads\devices.csv`: false,
		`C:\x.exe\site.crt`:                false,
		"uk.log":                           false,
		"setup.EXE":                        true,
		"a.pdf.lnk":                        true,
		"run.ps1. ":                        true,
		"x.msi":                            true,
	} {
		if got := ProgramFile(name); got != want {
			t.Errorf("ProgramFile(%q) = %v, want %v", name, got, want)
		}
	}
	cases := []struct {
		origin string
		target string
		want   bool
	}{
		{server, "https://opsdesk.example.com:8090/x", true},
		{server, "https://OPSDESK.example.com:8090/x", true},
		{server, "https://opsdesk.example.com:8091/x", false},
		{server, "https://opsdesk.example.com/x", false},
		{server, "http://opsdesk.example.com:8090/x", false},
		{server, "https://opsdesk.example.com:8090@evil.example/x", false},
		{"", "https://a/x", false},
		{"http://a", "http://a/x", false},
	}
	for _, c := range cases {
		if got := SameOrigin(c.origin, c.target); got != c.want {
			t.Errorf("SameOrigin(%q, %q) = %v, want %v", c.origin, c.target, got, c.want)
		}
	}
}

func TestPathOnlyNeverKeepsQuery(t *testing.T) {
	cases := map[string]string{
		"https://host:8090/app/updates?token=secret#frag": "/app/updates",
		"https://host/desktop/a.js?v=1":                   "/desktop/a.js",
		"https://host":                                    "/",
		"not a url %":                                     "(invalid)",
	}
	for raw, want := range cases {
		if got := PathOnly(raw); got != want {
			t.Errorf("PathOnly(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestWebErrorReason(t *testing.T) {
	cases := map[uint32]string{
		1:  "The server's certificate is not trusted.",
		5:  "The server's certificate is not trusted.",
		13: "The server name could not be found. Check the spelling.",
		8:  "There is no " + brand.This.Name + " server at that address.",
		6:  "The server did not answer. Is the VPN on?",
		7:  "The server did not answer. Is the VPN on?",
		12: "The server did not answer. Is the VPN on?",
		0:  "The server did not answer. Is the VPN on?",
	}
	for status, want := range cases {
		if got := WebErrorReason(status); got != want {
			t.Errorf("WebErrorReason(%d) = %q, want %q", status, got, want)
		}
	}
}
