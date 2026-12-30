package invitation

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wintray/internal/desk/probe"
)

const good = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN_-0"

func TestReadLink(t *testing.T) {
	if l, ok, err := ReadLink(" https://VPN.example.com:8090/i/" + good[:20] + "\n" + good[20:] + " "); !ok || err != nil || l != (Link{Origin: "https://vpn.example.com:8090", Token: good}) {
		t.Errorf("%+v %v %v", l, ok, err)
	}
	for _, other := range []string{"vpn.example.com", "https://vpn.example.com", "http://vpn.example.com/i/" + good, "opsdesk://join?server=a.example&name=anna"} {
		if _, ok, _ := ReadLink(other); ok {
			t.Errorf("%q is taken for an invitation", other)
		}
	}
	for _, bad := range []string{"https://vpn.example.com/i/", "https://vpn.example.com/i/" + good[4:], "https://vpn.example.com/i/" + good + "/open",
		"https://x@vpn.example.com/i/" + good, "https://vpn.example.com/i/" + good + "?x=1"} {
		if _, ok, err := ReadLink(bad); !ok || err == nil {
			t.Errorf("%q: %v %v", bad, ok, err)
		}
	}
}

// The link names the server's own certificate: then nobody is asked, and nothing goes to a server with another one.
func TestKnown(t *testing.T) {
	asked := 0
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		fmt.Fprint(w, "to use the VPN on <strong>home</strong>, as <strong>anna</strong>. This link shows")
	}))
	s.StartTLS()
	defer s.Close()
	pin := strings.ToLower(strings.ReplaceAll(probe.Fingerprint(t.Context(), s.URL), ":", ""))
	l, ok, err := ReadLink(s.URL + "/i/" + good + "#cert=" + strings.ToUpper(pin))
	if !ok || err != nil || l.Cert != pin {
		t.Fatalf("%+v %v %v", l, ok, err)
	}
	if f, got, err := l.Known(t.Context()); err != nil || f.Person != "anna" || got != pin {
		t.Errorf("%+v %q %v", f, got, err)
	}
	asked = 0
	l.Cert = strings.Repeat("0", 64)
	if _, got, err := l.Known(t.Context()); !errors.Is(err, ErrPosing) || got != "" || asked != 0 {
		t.Errorf("the link went to another server: %q %v, asked %d times", got, err, asked)
	}
	// One that this PC trusts is no better.
	roots = x509.NewCertPool()
	roots.AddCert(s.Certificate())
	defer func() { roots = nil }()
	if _, got, err := l.Known(t.Context()); !errors.Is(err, ErrPosing) || got != "" || asked != 0 {
		t.Errorf("a trusted certificate that is not the one of the link: %q %v, asked %d times", got, err, asked)
	}
	roots = nil
	l.Cert = ""
	if _, _, err := l.Known(t.Context()); !errors.Is(err, ErrCertificate) || asked != 0 {
		t.Errorf("a link that says nothing: %v, asked %d times", err, asked)
	}
	for _, other := range []string{"", "#", "#cert=", "#cert=0", "#x"} {
		if l, ok, err := ReadLink("https://vpn.example.com/i/" + good + other); !ok || err != nil || l.Cert != "" {
			t.Errorf("%q: %+v %v %v", other, l, ok, err)
		}
	}
}

func TestLook(t *testing.T) {
	status, page, asked := 200, "", 0
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if asked++; r.Method != http.MethodGet || r.URL.Path != "/i/"+good {
			t.Error("asked", r.Method, r.URL)
		}
		w.WriteHeader(status)
		fmt.Fprint(w, page)
	}))
	s.Config.ErrorLog = nil
	s.StartTLS()
	defer s.Close()
	l := Link{Origin: s.URL, Token: good}
	if _, err := l.Look(t.Context(), ""); !errors.Is(err, ErrCertificate) || asked != 0 {
		t.Fatalf("the link went to a server that nobody vouches for: %v, %d", err, asked)
	}
	if _, err := l.Look(t.Context(), strings.Repeat("0", 64)); !errors.Is(err, ErrCertificate) || asked != 0 {
		t.Fatalf("the link went to another certificate: %v, %d", err, asked)
	}
	pin := probe.Fingerprint(t.Context(), s.URL)
	for _, c := range []struct {
		status int
		page   string
		want   Found
		says   string
	}{
		{200, "to use the VPN on <strong>home</strong>, as <strong>anna</strong>. This link shows", Found{Person: "anna"}, ""},
		{200, "This link gives <strong>pc</strong> access to the VPN", Found{Device: "pc"}, ""},
		{200, "This link has already been used. Ask for a new one.", Found{}, "already been used"},
		{200, "This link has expired. Ask for a new one.", Found{}, "expired"},
		{404, "Not Found", Found{}, "does not know"}, {302, "", Found{}, "does not know"}, {200, "<h1>hello</h1>", Found{}, "does not know"},
		{429, "", Found{}, "Too many"},
	} {
		status, page = c.status, c.page
		got, err := l.Look(t.Context(), pin)
		if got != c.want || (err == nil) != (c.says == "") || err != nil && (!strings.Contains(err.Error(), c.says) || strings.Contains(err.Error(), good)) {
			t.Errorf("%d %q: %+v %v", c.status, c.page, got, err)
		}
	}
}
