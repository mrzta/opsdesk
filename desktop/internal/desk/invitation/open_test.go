package invitation

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"wintray/internal/desk/probe"
)

func TestOpen(t *testing.T) {
	person, opened := true, 0
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie("s")
		switch r.Method + r.URL.Path {
		case "GET/i/" + good:
			http.SetCookie(w, &http.Cookie{Name: "s", Value: "1", Path: "/", Secure: true})
			if person {
				fmt.Fprint(w, `on <strong>home</strong>, as <strong>anna</strong>. <input type="hidden" name="csrf" value="0123456789">`)
			} else {
				fmt.Fprint(w, `This link gives <strong>pc</strong> access <input type="hidden" name="csrf" value="0123456789">`)
			}
		case "POST/i/" + good + "/open":
			if opened++; r.FormValue("csrf") != "0123456789" || c == nil {
				t.Error("the form is not the page's")
			}
			fmt.Fprint(w, "<dt>Password</dt><dd>ABCD-EFGH</dd>")
		case "GET/i/" + good + "/download":
			if c == nil {
				w.WriteHeader(http.StatusForbidden)
			}
			fmt.Fprint(w, "[Interface]")
		default:
			t.Error(r.Method, r.URL)
		}
	}))
	s.StartTLS()
	defer s.Close()
	l := Link{Origin: s.URL, Token: good}
	if _, err := l.Open(t.Context(), ""); err == nil || opened != 0 {
		t.Error("a server that nobody vouches for got the link")
	}
	pin := probe.Fingerprint(t.Context(), s.URL)
	if o, err := l.Open(t.Context(), pin); err != nil || o != (Opened{Person: "anna", Password: "ABCD-EFGH"}) {
		t.Errorf("%+v %v", o, err)
	}
	person = false
	if o, err := l.Open(t.Context(), pin); err != nil || o.Conf != "[Interface]" {
		t.Errorf("%+v %v", o, err)
	}
}
