package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/domain"
)

// Once the server has a certificate for its name, a browser that comes from the internet goes there. Nobody else is sent away from where they are.
func TestBrowsersGoToTheName(t *testing.T) {
	s := testServer(t, "password")
	const stranger, home, address = "203.0.113.7:5000", "192.168.1.7:5000", "203.0.113.5:8090"
	ask := func(from, host, method, at string, more ...string) *httptest.ResponseRecorder {
		r, w := httptest.NewRequest(method, "https://"+host+at, strings.NewReader("{}")), httptest.NewRecorder()
		r.RemoteAddr = from
		for i := 0; i < len(more); i += 2 {
			r.Header.Set(more[i], more[i+1])
		}
		s.Handler().ServeHTTP(w, r)
		return w
	}
	const page = "/i/abc?x=1"
	opens := []string{"Sec-Fetch-Mode", "navigate", "Accept", "text/html,*/*;q=0.8"} // what a browser says when somebody opens a page
	if w := ask(stranger, address, http.MethodGet, page, opens...); w.Code == http.StatusPermanentRedirect {
		t.Fatal("sent to a name that is not there")
	}
	s.Domain = domain.Sandbox("vpn.example.com", time.Now(), time.Now().Add(time.Hour))
	for _, x := range []struct {
		from, host, method, at string
		more                   []string
		goes                   bool
	}{
		{stranger, address, http.MethodGet, page, opens, true},
		{stranger, address, http.MethodHead, "/app/devices", nil, true},
		{stranger, address, http.MethodGet, "/setup?token=x", nil, true},
		{stranger, address, http.MethodGet, "/login", nil, true},
		{stranger, "vpn.example.com:8090", http.MethodGet, "/login", nil, true},
		{"[2001:db8::7]:5000", address, http.MethodGet, "/login", nil, true},
		{stranger, "vpn.example.com", http.MethodGet, "/login", nil, false},
		{stranger, "VPN.example.com:443", http.MethodGet, "/login", nil, false}, // it would go round in circles
		{stranger, "other.example.com:8090", http.MethodGet, "/login", nil, false},
		{home, address, http.MethodGet, page, opens, false}, // the name may not lead back in from there
		{"100.64.3.4:5000", address, http.MethodGet, page, opens, false},
		{"[fd00::7]:5000", address, http.MethodGet, page, opens, false},
		{"127.0.0.1:5000", address, http.MethodGet, page, opens, false},
		// What the apps ask, with the certificate that they know.
		{stranger, address, http.MethodGet, page, nil, false}, // Windows and Ubuntu look at an invitation
		{stranger, address, http.MethodGet, page, []string{"User-Agent", "OpsDesk VPN for Android"}, false},
		{stranger, address, http.MethodGet, "/login", []string{"Accept", "application/json"}, false},
		{stranger, address, http.MethodGet, "/api/health", nil, false},
		{stranger, address, http.MethodPost, "/api/v1/people/hello", nil, false},
		{stranger, address, http.MethodPost, "/api/v1/people/join", nil, false},
		{stranger, address, http.MethodPost, "/pc/join", nil, false},
		{stranger, address, http.MethodGet, "/api/v1/device", nil, false},
		{stranger, address, http.MethodGet, "/api/stream", []string{"Authorization", "Bearer x"}, false},
		{stranger, address, http.MethodGet, "/api/agent/vpn/settings", []string{"Authorization", "Bearer x"}, false},
		{stranger, address, http.MethodPost, "/login", nil, false}, // a form that was open already
	} {
		w := ask(x.from, x.host, x.method, x.at, x.more...)
		if goes := w.Code == http.StatusPermanentRedirect; goes != x.goes || goes && w.Header().Get("Location") != "https://vpn.example.com"+x.at || goes && w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%+v: %d %q", x, w.Code, w.Header().Get("Location"))
		}
	}
	// Past its end nobody is sent to a warning.
	s.Domain = domain.Sandbox("vpn.example.com", time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	if w := ask(stranger, address, http.MethodGet, page, opens...); w.Code == http.StatusPermanentRedirect {
		t.Error("sent to a certificate that has ended")
	}
}
