package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The link of an invitation is all that an app needs, pasted or scanned: it gives the phone its device, once, and leaves the password alone.
func TestAnAppJoinsWithTheLink(t *testing.T) {
	b := &box{online: map[string]bool{}}
	s := serverWith(t, b, 8, 1, "")
	admin := s.OpContext
	admin.SessionID, _ = s.Sessions.Create("test", "192.0.2.1")
	op := func(id, in string) (map[string]any, error) {
		got, err := s.Registry.Execute(t.Context(), id, admin, json.RawMessage(in))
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
	join := func(token, device, machine string) (status int, result map[string]any, said string) {
		body, _ := json.Marshal(map[string]string{"token": token, "device": device, "machine": machine})
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "https://203.0.113.5:8090/api/v1/people/join", strings.NewReader(string(body))))
		var out struct {
			Result map[string]any
			Error  struct{ Code, Message string }
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if w.Header().Get("Set-Cookie") != "" {
			t.Error("an app gets a session")
		}
		return w.Code, out.Result, out.Error.Code + ": " + out.Error.Message
	}
	invite := func(name string) string {
		t.Helper()
		token, _ := must("people.invite", `{"name":"`+name+`"}`)["token"].(string)
		return token
	}

	link := func(want string) { // what the owner sees of the newest one
		t.Helper()
		l, _ := must("people.list", `{}`)["people"].([]map[string]any)[0]["invite"].(map[string]any)
		if got := fmt.Sprint(l["state"], " ", l["used_from"], " ", l["used"] != int64(0)); got != want {
			t.Errorf("the owner sees %q, not %q", got, want)
		}
	}

	password, _ := must("people.add", `{"name":"anna"}`)["password"].(string)
	if l := must("people.list", `{}`)["people"].([]map[string]any)[0]["invite"].(map[string]any); l != nil {
		t.Error("a link that nobody made:", l)
	}
	first := invite("anna")
	link("active  false")
	if code, got, said := join(first, "Pixel", "m1"); code != http.StatusOK || got["device"] != "Pixel" || got["person"] != "anna" || !strings.Contains(got["config"].(string), "SECRET-Pixel") {
		t.Fatalf("%d %v %s", code, got, said)
	}
	link("used 192.0.2.1 true")
	if code, got, said := join(first, "Pixel", "m1"); code != http.StatusGone || got != nil || !strings.Contains(said, "already been used") {
		t.Errorf("the link works twice: %d %v %s", code, got, said)
	}
	if code, _ := app(t, s, "anna", password, "pc", "m2"); code != http.StatusOK {
		t.Error("the password is not the same any more")
	}
	if _, got, _ := join(invite("anna"), "Pixel", "m1"); got["device"] != "Pixel" {
		t.Errorf("the same phone gets another device: %v", got)
	}
	for _, wrong := range []string{"", "x", strings.Repeat("a", 43)} {
		if code, _, said := join(wrong, "x", "x"); code != http.StatusNotFound || !strings.HasPrefix(said, "not_found: ") {
			t.Errorf("%q: %d %s", wrong, code, said)
		}
	}

	// What does not work out does not use the link up.
	must("clients.disable", `{"name":"Pixel"}`)
	again := invite("anna")
	if code, _, said := join(again, "Pixel", "m1"); code != http.StatusForbidden || !strings.Contains(said, "switched off") {
		t.Errorf("a device that is switched off: %d %s", code, said)
	}
	must("clients.enable", `{"name":"Pixel"}`)
	if code, _, said := join(again, "Pixel", "m1"); code != http.StatusOK {
		t.Errorf("the link was used up for nothing: %d %s", code, said)
	}
	gone := invite("anna")
	must("people.switch", `{"name":"anna","on":false}`)
	if code, _, _ := join(gone, "Pixel", "m1"); code != http.StatusGone {
		t.Errorf("somebody who is switched off joins: %d", code)
	}

	// A device of its own, without a person.
	must("clients.add", `{"name":"tablet","profile":"full","expiry":"never"}`)
	token, _ := must("invites.create", `{"name":"tablet"}`)["token"].(string)
	if code, got, said := join(token, "other", "m9"); code != http.StatusOK || got["device"] != "tablet" || got["person"] != "" || !strings.Contains(got["config"].(string), "SECRET-tablet") {
		t.Errorf("%d %v %s", code, got, said)
	}
	if _, err := op("invites.link", `{"token":"`+token+`","address":"https://203.0.113.5:8090"}`); err == nil {
		t.Error("there is a code for a link that was used")
	}

	// The mail address of a person: for the page, and encrypted in the file.
	must("people.add", `{"name":"carl","email":" Carl <carl@example.com> "}`)
	if _, err := op("people.add", `{"name":"dora","email":"dora"}`); err == nil {
		t.Error("that is no mail address")
	}
	list, _ := json.Marshal(must("people.list", `{}`))
	kept, _ := os.ReadFile(s.Config.Path("people.json"))
	if !strings.Contains(string(list), `"email":"carl@example.com"`) || strings.Contains(string(list), "dora") || strings.Contains(string(kept), "example.com") || !strings.Contains(string(kept), "enc:v1:") {
		t.Errorf("%s\n%s", list, kept)
	}

	// The page of the link gives it to the app: to ours and no other on a phone, and as a code on a PC.
	hers := invite("carl")
	for agent, want := range map[string]string{
		"Mozilla/5.0 (Linux; Android 16) Chrome": `href="intent://invite?link=https%3A%2F%2F203.0.113.5%3A8090%2Fi%2F` + hers + `#Intent;scheme=opsdesk;package=uk.devops.opsdesk;S.browser_fallback_url=https`,
		"Mozilla/5.0 (Windows NT 10.0)":          "Scan the code",
	} {
		r, w := httptest.NewRequest(http.MethodGet, "https://203.0.113.5:8090/i/"+hers, nil), httptest.NewRecorder()
		r.Header.Set("User-Agent", agent)
		s.Handler().ServeHTTP(w, r)
		if page := w.Body.String(); w.Code != http.StatusOK || agent[13] == 'L' && !strings.Contains(page, want) || strings.Contains(page, "ZgotmplZ") {
			t.Errorf("%s: %s", agent, page)
		}
	}
	// The link in it goes to this server, wherever the request says that it is.
	s.OpContext.Config.AppPort = 8090
	for asked, want := range map[string]string{"evil.example:8090": "203.0.113.5:8090", "evil.example": "203.0.113.5:8090", "10.8.0.1:8090": "10.8.0.1:8090", "192.168.1.5:9443": "192.168.1.5:9443"} {
		r, w := httptest.NewRequest(http.MethodGet, "/i/"+hers, nil), httptest.NewRecorder()
		r.Host = asked
		r.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 16) Chrome")
		s.Handler().ServeHTTP(w, r)
		if page := w.Body.String(); !strings.Contains(page, "link=https%3A%2F%2F"+url.QueryEscape(want)+"%2Fi%2F") || strings.Contains(page, "evil") {
			t.Errorf("asked at %s the link is not to %s: %s", asked, want, page)
		}
	}
	if s.OpContext.Invites.Lookup(hers).State() != "active" {
		t.Error("looking at the page uses the link up")
	}

	// The link that is shown, mailed and scanned is one and the same, and says which certificate is the server's.
	token, _ = must("invites.create", `{"name":"tablet"}`)["token"].(string)
	const at = `,"address":" https://203.0.113.5:8090/ "}`
	if got := must("invites.link", `{"token":"`+token+`"`+at)["link"]; got != "https://203.0.113.5:8090/i/"+token {
		t.Errorf("without a certificate of its own: %v", got)
	}
	if err := os.MkdirAll(filepath.Dir(s.Config.TLSCertFile()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.Config.TLSCertFile(), []byte("-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got := must("invites.link", `{"token":"`+token+`"`+at)["link"]; got != "https://203.0.113.5:8090/i/"+token+"#cert="+abc {
		t.Errorf("%v", got)
	}
	for _, bad := range []string{"", "http://a.example", "https://a.example/x", "https://u@a.example", "a.example"} {
		if _, err := op("invites.link", `{"token":"`+token+`","address":"`+bad+`"}`); err == nil {
			t.Errorf("%q is taken for the address of the page", bad)
		}
	}
}
