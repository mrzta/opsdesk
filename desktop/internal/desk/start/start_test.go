package start

import (
	"encoding/json"
	"strings"
	"testing"

	"wintray/brand"
)

func TestResolveStartPage(t *testing.T) {
	cases := []struct {
		method string
		path   string
		status int
		ctype  string
	}{
		{"GET", "/", 200, "text/html; charset=utf-8"},
		{"GET", "/index.html", 200, "text/html; charset=utf-8"},
		{"HEAD", "/start.css", 200, "text/css; charset=utf-8"},
		{"GET", "/start.js", 200, "text/javascript; charset=utf-8"},
		{"GET", "/other", 404, "text/plain; charset=utf-8"},
		{"GET", "/desktop/", 404, "text/plain; charset=utf-8"},
		{"POST", "/", 405, "text/plain; charset=utf-8"},
	}
	for _, c := range cases {
		r := Resolve(c.method, c.path)
		if r.Status != c.status || r.ContentType != c.ctype {
			t.Errorf("%s %s = %d %q, want %d %q", c.method, c.path, r.Status, r.ContentType, c.status, c.ctype)
		}
		if c.method == "HEAD" && len(r.Body) != 0 {
			t.Errorf("HEAD %s returned a body", c.path)
		}
	}
	body := string(Resolve("GET", "/").Body)
	if !strings.Contains(body, brand.This.Name) || !strings.Contains(body, "Link or address of your server") || !strings.Contains(body, ">Connect<") {
		t.Fatalf("start page missing expected content")
	}
	if strings.Contains(body, "__NAME__") {
		t.Fatalf("start page kept a name placeholder")
	}
	if strings.Contains(body, "http://") || strings.Contains(body, "<style") || strings.Contains(body, "<script>") {
		t.Fatalf("start page has inline or insecure content")
	}
}

func TestParseMessage(t *testing.T) {
	good := []struct {
		raw    string
		action string
		addr   string
	}{
		{`{"action":"ready"}`, "ready", ""},
		{`{"action":"connect","address":"https://opsdesk.example.com:8090"}`, "connect", "https://opsdesk.example.com:8090"},
		{`{"action":"connect","address":""}`, "connect", ""},
		{`{"action":"trust"}`, "trust", ""},
		{`{"action":"code"}`, "code", ""},
		{`{"action":"file"}`, "file", ""},
		{`{"action":"check"}`, "check", ""},
		{`{"action":"install"}`, "install", ""},
	}
	for _, c := range good {
		m, err := ParseMessage(c.raw)
		if err != nil || m.Action != c.action || m.Address != c.addr {
			t.Errorf("ParseMessage(%q) = %+v, %v", c.raw, m, err)
		}
	}
	bad := []string{
		``, `not json`, `[]`, `"text"`, `{"action":"ready"} trailing`,
		`{"action":"launch"}`, `{"action":5}`, `{"action":"ready","extra":1}`,
		`{"action":"connect"}`, `{"action":"connect","address":5}`,
		`{"action":"connect","address":"x","extra":1}`,
		`{"action":"connect","address":"a","address":"b"}`,
		`{"action":"connect","address":"` + strings.Repeat("a", 2001) + `"}`,
		`{"action":"connect","address":"` + strings.Repeat("a", MaxMessage) + `"}`,
	}
	for _, raw := range bad {
		if m, err := ParseMessage(raw); err == nil {
			t.Errorf("ParseMessage(%q) accepted as %+v", raw, m)
		}
	}
}

func TestStateMessage(t *testing.T) {
	raw := StateMessage(`https://host:8090`, `A "quoted" reason`, true)
	var got struct {
		Type    string `json:"type"`
		Address string `json:"address"`
		Reason  string `json:"reason"`
		Trust   bool   `json:"trust"`
	}
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatal(err)
	}
	if got.Type != "state" || got.Address != "https://host:8090" || got.Reason != `A "quoted" reason` || !got.Trust {
		t.Fatalf("state = %+v", got)
	}
}

func TestSameOrigin(t *testing.T) {
	for _, raw := range []string{
		"https://start.opsdesk-app/",
		"https://start.opsdesk-app/index.html",
		"https://START.opsdesk-app/",
	} {
		if !SameOrigin(raw) {
			t.Errorf("%q should be the start page origin", raw)
		}
	}
	for _, raw := range []string{
		"https://opsdesk.example.com/",
		"http://start.opsdesk-app/",
		"https://start.opsdesk-app:8443/",
		"https://user@start.opsdesk-app/",
		"https://start.opsdesk-app.evil.example/",
		"",
	} {
		if SameOrigin(raw) {
			t.Errorf("%q should be refused", raw)
		}
	}
}
