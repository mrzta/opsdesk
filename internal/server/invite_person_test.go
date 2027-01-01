package server

import (
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/mrzta/opsdesk/internal/people"
)

// A person who is invited gets a password that nobody had before, once, and no other way.
func TestAPersonIsInvited(t *testing.T) {
	b := &box{online: map[string]bool{}}
	s := serverWith(t, b, 8, 1, "")
	op := func(id, in string) (map[string]any, error) {
		got, err := s.Registry.Execute(t.Context(), id, s.OpContext, json.RawMessage(in))
		out, _ := got.(map[string]any)
		s.Fresh()
		return out, err
	}
	must := func(id, in string) map[string]any {
		t.Helper()
		out, err := op(id, in)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		return out
	}
	word := regexp.MustCompile(`[2-9A-Z]{4}(-[2-9A-Z]{4}){3}`)
	csrf := regexp.MustCompile(`name="csrf" value="([\w-]+)"`)
	visit := func(token string) (page, answer string) {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://203.0.113.5:8090/i/"+token, nil))
		page = html.UnescapeString(w.Body.String())
		field := csrf.FindStringSubmatch(page)
		if field == nil {
			return page, ""
		}
		r := httptest.NewRequest(http.MethodPost, "https://203.0.113.5:8090/i/"+token+"/open", strings.NewReader(url.Values{"csrf": {field[1]}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range w.Result().Cookies() {
			r.AddCookie(c)
		}
		w = httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Error("the page with the password may be kept")
		}
		return page, html.UnescapeString(w.Body.String())
	}
	signsIn := func(password string) bool {
		code, _ := app(t, s, "anna", password, "pc", "m1")
		s.Fresh()
		return code == http.StatusOK
	}

	if _, err := op("people.invite", `{"name":"nobody"}`); err == nil {
		t.Error("nobody was invited")
	}
	first, _ := must("people.add", `{"name":"anna"}`)["password"].(string)
	token, _ := must("people.invite", `{"name":" Anna ","ttl":"7d"}`)["token"].(string)
	if !signsIn(first) {
		t.Error("the old password ends before the link is opened")
	}
	page, answer := visit(token)
	password := word.FindString(answer)
	if word.MatchString(page) || !strings.Contains(page, "as <strong>anna</strong>") || password == "" || !strings.Contains(answer, "<dd>203.0.113.5</dd>") || strings.Contains(answer, ".conf") {
		t.Fatalf("%s\n----\n%s", page, answer)
	}
	if !strings.Contains(answer, `href="opsdesk://join?name=anna&server=203.0.113.5"`) || strings.Contains(page, "opsdesk://") {
		t.Errorf("the link into the app is wrong: %s", answer)
	}
	if !signsIn(password) || signsIn(first) {
		t.Error("the new password does not count, or the old one still does")
	}
	if page, answer := visit(token); answer != "" || word.MatchString(page) || !strings.Contains(page, "already been used") {
		t.Error("the link works twice:", page)
	}
	if _, err := op("invites.get_config", `{"token":"`+token+`","granted_at":9999999999}`); err == nil {
		t.Error("the link of a person gives a profile")
	}

	// A full disk: the link is not used up when there is no password to show.
	must("people.add", `{"name":"eve"}`)
	hers, _ := must("people.invite", `{"name":"eve"}`)["token"].(string)
	full, whole := s.Config.State, s.People
	for len(full) < 4080 { // the file has room in there, and a new one next to it has not: its path would be too long
		full = filepath.Join(full, strings.Repeat("d", min(200, 4080-len(full))))
	}
	if err := errors.Join(os.MkdirAll(full, 0o700), os.Link(s.Config.Path("people.json"), filepath.Join(full, "p"))); err != nil {
		t.Fatal(err)
	}
	s.People = people.New(filepath.Join(full, "p"))
	if _, answer := visit(hers); word.MatchString(answer) {
		t.Fatalf("it could be written: %s", answer)
	}
	if s.People = whole; s.Invites.Lookup(hers).State() != "active" {
		t.Error("the link is used up, and nobody saw a password")
	}

	for what, end := range map[string][2]string{
		"a new password": {"people.password", `{"name":"anna"}`}, "a newer link": {"people.invite", `{"name":"anna"}`},
		"switched off": {"people.switch", `{"name":"anna","on":false}`}, "removed": {"people.remove", `{"name":"anna"}`},
	} {
		_, _ = op("people.add", `{"name":"anna"}`) // after removed
		must("people.switch", `{"name":"anna","on":true}`)
		token, _ := must("people.invite", `{"name":"anna"}`)["token"].(string)
		must(end[0], end[1])
		if page, answer := visit(token); answer != "" || !strings.Contains(page, "revoked") {
			t.Errorf("%s: the link still works: %s", what, page)
		}
	}
	must("people.add", `{"name":"bob"}`)
	must("people.switch", `{"name":"bob","on":false}`)
	if _, err := op("people.invite", `{"name":"bob"}`); err == nil {
		t.Error("somebody who is switched off was invited")
	}
}
