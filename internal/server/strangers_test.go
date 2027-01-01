package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/proxy"
)

// What somebody can do to the server without signing in.

// serverWith has an account whose password takes so many rounds to check.
func serverWith(t *testing.T, hc helper.Caller, memory, rounds uint32, more string) *Server {
	t.Helper()
	dir, salt := t.TempDir(), []byte("salt")
	sum := base64.RawStdEncoding.EncodeToString(argon2.IDKey([]byte(password), salt, rounds, memory, 1, 32))
	admin := fmt.Sprintf(`{"user":"admin","hash":"$argon2id$v=19$m=%d,t=%d,p=1$%s$%s"%s}`, memory, rounds, base64.RawStdEncoding.EncodeToString(salt), sum, more)
	if err := os.WriteFile(filepath.Join(dir, "admin.json"), []byte(admin), 0o600); err != nil {
		t.Fatal(err)
	}
	return New(config.Config{State: dir, ActionLog: filepath.Join(dir, "actions.log"), Auth: "password", Version: "4.2.0"}, hc)
}

// send is a request with a browser's cookie, and an answer as data.
func send(s *Server, method, at, form string, sd auth.SessionData) *httptest.ResponseRecorder {
	r, w := httptest.NewRequest(method, at, strings.NewReader(form)), httptest.NewRecorder()
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-CSRF-Token", sd.CSRF)
	cookie := httptest.NewRecorder()
	s.CookieCodec.WriteCookie(cookie, sd)
	r.Header.Set("Cookie", cookie.Header().Get("Set-Cookie"))
	s.Handler().ServeHTTP(w, r)
	return w
}

type counting struct {
	io.Reader
	read int
}

func (c *counting) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	c.read += n
	return n, err
}

func TestAStrangerSendsLittle(t *testing.T) {
	s := testServer(t, "password")
	for _, at := range []string{"/api/v1/files/backup", "/api/v1/ops/clients.add", "/login", "/pc/join", "/api/v1/device/exit", "/api/v1/device/lan", "/api/v1/people/hello", "/api/v1/people/login"} {
		for _, kind := range []string{"multipart/form-data; boundary=XX", "application/x-www-form-urlencoded", "application/json"} {
			start := "--XX\r\nContent-Disposition: form-data; name=\"archive\"; filename=\"a\"\r\n\r\n"
			body := &counting{Reader: io.MultiReader(strings.NewReader(start), strings.NewReader(strings.Repeat("a", 8<<20)))}
			r := httptest.NewRequest(http.MethodPost, at, body)
			r.Header.Set("Content-Type", kind)
			w := httptest.NewRecorder()
			if s.Handler().ServeHTTP(w, r); w.Code < 400 || body.read > 2*defaultFormLimit {
				t.Errorf("%s as %s: %d, and %d bytes were read", at, kind, w.Code, body.read)
			}
		}
	}
}

// atWork is a root helper that takes long, unless nobody waits for it any more.
type atWork struct{}

func (atWork) Call(ctx context.Context, argv []string, _ []byte) ([]byte, error) {
	if argv[0] == "backup-restore" {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(3 * bodyWait):
		}
	}
	return []byte("{}"), nil
}

// restoring is a request whose body is there at once, and whose answer takes long.
func restoring(web *httptest.Server, s *Server) (time.Duration, error) {
	s.passwordOnly = true
	sid, err := s.Sessions.Create("", "127.0.0.1")
	if err != nil {
		return 0, err
	}
	admin, _ := s.Accounts.Load()
	cookie := httptest.NewRecorder()
	s.CookieCodec.WriteCookie(cookie, auth.SessionData{SID: sid, User: "admin", FP: auth.Fingerprint(admin), CSRF: "c"})
	r, _ := http.NewRequest(http.MethodPost, web.URL+"/api/v1/ops/backups.restore", strings.NewReader(`{"backup_id":"upload-20261212-101500-0a1b2c3d","ack":true}`))
	r.Header = http.Header{"Cookie": cookie.Result().Header["Set-Cookie"], "X-Csrf-Token": {"c"}}
	began := time.Now()
	resp, err := web.Client().Do(r)
	if err == nil {
		defer resp.Body.Close()
		if text, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusOK {
			err = fmt.Errorf("%d %s", resp.StatusCode, text)
		}
	}
	return time.Since(began), err
}

// deadlines notes until when a connection may be read.
type deadlines struct {
	http.ResponseWriter
	last time.Time
}

func (d *deadlines) SetReadDeadline(until time.Time) error { d.last = until; return nil }

func TestABodyThatStopsComing(t *testing.T) {
	conn := &deadlines{}
	b := &body{io.NopCloser(strings.NewReader("a")), http.NewResponseController(conn), true}
	if _, _ = b.Read(make([]byte, 1)); conn.last.IsZero() {
		t.Error("a piece of a body has no time limit")
	}
	for range 2 {
		if _, err := b.Read(make([]byte, 1)); err != io.EOF || !conn.last.IsZero() {
			t.Error("after the body the limit stays", err)
		}
	}
	defer func(d time.Duration) { bodyWait = d }(bodyWait)
	bodyWait = 400 * time.Millisecond
	s := serverWith(t, atWork{}, 8, 1, "")
	token, _, err := s.AppTokens.Create("App", "look", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, http2 := range []bool{false, true} {
		web := httptest.NewUnstartedServer(s.Handler())
		web.EnableHTTP2 = http2
		web.StartTLS()
		defer web.Close()
		// slowly sends two bytes, then more as often as it says, and then nothing.
		slowly := func(at, token string, more int) (took time.Duration, err error) {
			body, in := io.Pipe()
			defer in.Close()
			pause := bodyWait / 2
			go func() {
				for range 2 + more {
					if _, err := in.Write([]byte("a")); err != nil {
						return
					}
					time.Sleep(pause)
				}
			}()
			ctx, stop := context.WithTimeout(t.Context(), 20*bodyWait)
			defer stop()
			r, _ := http.NewRequestWithContext(ctx, http.MethodPost, web.URL+at, body)
			r.ContentLength = 100
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if token != "" {
				r.Header.Set("Authorization", "Bearer "+token)
			}
			began := time.Now()
			resp, err := web.Client().Do(r)
			if err == nil {
				resp.Body.Close()
			}
			if ctx.Err() != nil {
				err = ctx.Err()
			}
			return time.Since(began), err
		}
		if took, err := slowly("/login", "", 10); err == context.DeadlineExceeded || took > 3*bodyWait { //nolint:errorlint // its own
			t.Errorf("HTTP/2 %t: a stranger keeps the server waiting for %s: %v", http2, took, err)
		}
		if took, err := slowly("/api/v1/ops/logs.send", token, 6); err == context.DeadlineExceeded || took < 3*bodyWait || took > 8*bodyWait { //nolint:errorlint // its own
			t.Errorf("HTTP/2 %t: whoever is known may be slow, but not stop: %s, %v", http2, took, err)
		}
		if took, err := restoring(web, s); err != nil || took < 3*bodyWait {
			t.Errorf("HTTP/2 %t: work that takes long is cut off after %s: %v", http2, took, err)
		}
		// The live stream has no body, and no end.
		r, _ := http.NewRequest(http.MethodGet, web.URL+"/api/stream", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		resp, err := web.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		ended := make(chan struct{})
		go func() { _, _ = io.Copy(io.Discard, resp.Body); close(ended) }()
		select {
		case <-ended:
			t.Errorf("HTTP/2 %t: the live stream ended", http2)
		case <-time.After(3 * bodyWait):
		}
		resp.Body.Close()
	}
}

func TestALockIsOneLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, sd := serverWith(t, quiet{}, 8, 1, ""), auth.SessionData{CSRF: "c"}
		for range 40 {
			send(s, http.MethodPost, "/login", "username=admin&password=wrong", sd)
		}
		if log, _ := os.ReadFile(s.Config.ActionLog); strings.Count(string(log), "\n") != 6 || strings.Count(string(log), "rate-limited") != 1 {
			t.Errorf("%s", log)
		}
	})
}

func TestManyPasswordsAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, sd := serverWith(t, quiet{}, 8, 1, ""), auth.SessionData{CSRF: "c"}
		var all sync.WaitGroup
		var wrong, locked atomic.Int32
		for range 100 {
			all.Go(func() {
				switch send(s, http.MethodPost, "/login", "username=admin&password=wrong", sd).Code {
				case http.StatusUnauthorized:
					wrong.Add(1)
				case http.StatusTooManyRequests:
					locked.Add(1)
				}
			})
		}
		all.Wait()
		if wrong.Load() != 5 || locked.Load() != 95 {
			t.Errorf("%d passwords were checked, %d refused", wrong.Load(), locked.Load())
		}
	})
}

// For a moment the account cannot be read, right after the password: that is no account without a second factor.
func TestAnUnreadableAccountHasASecondFactor(t *testing.T) {
	const totp = `,"totp":{"secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","last_step":-1,"recovery":[]}`
	for what, ask := range map[string]func(s *Server) string{
		"/login/2fa": func(s *Server) string {
			return send(s, http.MethodPost, "/login", "username=admin&password="+url.QueryEscape(password), auth.SessionData{CSRF: "c"}).Body.String()
		},
		"two-factor code is not right": func(s *Server) string {
			_, err := s.Registry.Execute(t.Context(), "web_interface.set", s.OpContext, json.RawMessage(`{"on":false,"password":"`+password+`"}`))
			return fmt.Sprint(err)
		},
	} {
		s := serverWith(t, quiet{}, 64*1024, 20, totp) // the check takes a while
		said := make(chan string)
		go func() { said <- ask(s) }()
		time.Sleep(300 * time.Millisecond)
		if err := os.WriteFile(s.Config.AdminFile(), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := <-said; !strings.Contains(got, what) {
			t.Errorf("not %q: %s", what, got)
		}
	}
}

// slowRoot counts what the root helper is asked.
type slowRoot struct{ status, snapshot atomic.Int32 }

func (h *slowRoot) Call(_ context.Context, argv []string, _ []byte) ([]byte, error) {
	switch argv[0] {
	case "status":
		h.status.Add(1)
		time.Sleep(100 * time.Millisecond)
		return []byte(`{"unit":"wg-quick@wg0","interface":"up","port":51820,"peer_count":7}`), nil
	case "snapshot":
		h.snapshot.Add(1)
	}
	return []byte("{}"), nil
}

func TestStrangersAskRootLittle(t *testing.T) {
	root := &slowRoot{}
	s := serverWith(t, root, 8, 1, "")
	var all sync.WaitGroup
	for range 200 {
		all.Go(func() {
			if got := send(s, http.MethodGet, "/api/health", "", auth.SessionData{}).Body.String(); got != `{"state":"ok"}`+"\n" {
				t.Errorf("a stranger reads %s", got)
			}
		})
	}
	all.Wait()
	if n := root.status.Load(); n != 1 {
		t.Errorf("200 strangers at once ask the root helper %d times", n)
	}
	// What a stranger sends makes nobody forget the devices, or it and this together would ask root each time.
	for range 20 {
		send(s, http.MethodPost, "/login/passkey/options", "", auth.SessionData{CSRF: "c"})
		send(s, http.MethodPost, "/api/v1/ops/clients.add", "", auth.SessionData{CSRF: "c"})
		r := httptest.NewRequest(http.MethodGet, "/api/v1/device", nil)
		r.Header.Set(deviceHeader, "1")
		s.Handler().ServeHTTP(httptest.NewRecorder(), r)
	}
	if n := root.snapshot.Load(); n > 5 {
		t.Errorf("the devices were read %d times", n)
	}
}

// A page that somebody left open: a device's file holds its key, so ten minutes later whoever sits there shows who they are first.
func TestADevicesFileAsksWhoIsThere(t *testing.T) {
	b := &box{online: map[string]bool{}, devices: []map[string]any{{"name": "tv", "ip": "10.8.0.9", "pubkey": "PUB-tv"}}}
	s := serverWith(t, b, 8, 1, "")
	s.passwordOnly = true
	admin, _ := s.Accounts.Load()
	sid, err := s.Sessions.Create("test", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	me := auth.SessionData{SID: sid, User: "admin", FP: auth.Fingerprint(admin), CSRF: "c"}
	const file = "/api/v1/files/clients/tv/config"
	if w := send(s, "GET", file, "", me); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "PrivateKey") {
		t.Fatalf("just signed in: %d %s", w.Code, w.Body)
	}
	saved := filepath.Join(s.Config.State, "sessions.json")
	text, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}
	old := regexp.MustCompile(`"confirmed": ?[0-9.e+]+`).ReplaceAll(text, []byte(`"confirmed":1`))
	if bytes.Equal(old, text) {
		t.Fatalf("no time in %s", text)
	}
	if err := os.WriteFile(saved, old, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{file, "/api/v1/files/clients/tv/qr.svg", "/api/v1/ops/clients.get_config?name=tv"} {
		if w := send(s, "GET", at, "", me); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "confirm_needed") || strings.Contains(w.Body.String(), "PrivateKey") {
			t.Errorf("%s of a page that was left open: %d %s", at, w.Code, w.Body)
		}
	}
	link := func() *httptest.ResponseRecorder { // it opens the same file, wherever somebody takes it
		r, w, c := httptest.NewRequest("POST", "/api/v1/ops/invites.create", strings.NewReader(`{"name":"tv"}`)), httptest.NewRecorder(), httptest.NewRecorder()
		s.CookieCodec.WriteCookie(c, me)
		for name, value := range map[string]string{"Accept": "application/json", "Content-Type": "application/json", "X-CSRF-Token": me.CSRF, "Cookie": c.Header().Get("Set-Cookie")} {
			r.Header.Set(name, value)
		}
		s.Handler().ServeHTTP(w, r)
		return w
	}
	if w := link(); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "confirm_needed") || strings.Contains(w.Body.String(), "token") {
		t.Errorf("a link to it: %d %s", w.Code, w.Body)
	}
	s.Sessions.Confirm(sid)
	if w := send(s, "GET", file, "", me); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "PrivateKey") {
		t.Errorf("after that: %d %s", w.Code, w.Body)
	}
	if w := link(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "token") {
		t.Errorf("a link after that: %d %s", w.Code, w.Body)
	}
}

// Behind a proxy a stranger is no device of the VPN, whatever lines they send before those of the proxy.
func TestAStrangerBehindAProxyIsNoDevice(t *testing.T) {
	b := &box{online: map[string]bool{}, devices: []map[string]any{{"name": "pc", "pubkey": "P", "ip": "10.8.0.9", "enabled": true}}}
	s := serverWith(t, b, 8, 1, "")
	ask := func(from string, forwarded ...string) int {
		r, w := httptest.NewRequest(http.MethodGet, "/api/v1/device", nil), httptest.NewRecorder()
		r.RemoteAddr = from
		r.Header.Set(deviceHeader, "1")
		if forwarded != nil {
			r.Header["X-Forwarded-For"] = forwarded
		}
		s.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if got := ask("10.8.0.9:5000"); got != http.StatusOK {
		t.Fatalf("the device itself: %d", got)
	}
	if got := ask("10.8.0.9:5000", "", "203.0.113.7"); got != http.StatusForbidden {
		t.Errorf("through an unknown proxy on the VPN: %d", got)
	}
	s.Config.TrustedProxies = proxy.ParseNetworks("192.0.2.1")
	if got := ask("192.0.2.1:5000", "10.8.0.9", "203.0.113.7"); got != http.StatusForbidden {
		t.Errorf("through the owner's proxy: %d", got)
	}
}

// Only so many wait for their passkey. One stranger who asks again and again must not push the others out.
func TestAStrangerBeginsFewPasskeys(t *testing.T) {
	s := serverWith(t, quiet{}, 8, 1, `,"passkeys":[{"id":"a","name":"key"}]`)
	ask := func(from string) int {
		r, w, cookie := httptest.NewRequest(http.MethodPost, "/login/passkey/options", nil), httptest.NewRecorder(), httptest.NewRecorder()
		s.CookieCodec.WriteCookie(cookie, auth.SessionData{CSRF: "c"})
		r.RemoteAddr = from
		r.Header = http.Header{"X-Csrf-Token": {"c"}, "Cookie": {cookie.Header().Get("Set-Cookie")}}
		s.Handler().ServeHTTP(w, r)
		return w.Code
	}
	asked := ask("203.0.113.7:1")
	for range 300 {
		ask("203.0.113.7:1")
	}
	if got := ask("203.0.113.7:1"); got != http.StatusTooManyRequests {
		t.Errorf("after 300: %d", got)
	}
	if got := ask("203.0.113.8:1"); got != asked {
		t.Errorf("somebody else: %d, not %d", got, asked)
	}
}

// failing is a root helper that says in its own words why it can not.
type failing struct {
	*box
	no atomic.Value // the command
}

func (h *failing) Call(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	if h.no.Load() == argv[0] {
		return nil, &helper.HelperError{Message: "helper failed: open /etc/wireguard/wg0.conf on 192.0.2.77: permission denied"}
	}
	return h.box.Call(ctx, argv, stdin)
}

// What goes wrong inside names files and addresses of this server. Where nobody signed in the answer does not.
func TestAStrangerReadsNothingFromInside(t *testing.T) {
	h := &failing{box: &box{online: map[string]bool{}, devices: []map[string]any{{"name": "pc", "pubkey": "P", "ip": "10.8.0.9", "enabled": true}}}}
	s := serverWith(t, h, 8, 1, `,"totp":{"secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","last_step":-1,"recovery":[]}`)
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	code, _, err := s.PCs.NewCode("pc")
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := s.Invites.Create("pc", "", "24h", "admin")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		fails, at, body string
		status          int
		code            string
	}{
		{"client-key-prepare", "/pc/join", `{"code":"` + code + `","public_key":"` + key + `"}`, http.StatusConflict, "refused"},
		{"conf", "/api/v1/people/join", `{"token":"` + token + `"}`, http.StatusInternalServerError, "internal"},
		{"links-status", "/api/v1/device/exit", `{"exit":"home"}`, http.StatusBadGateway, "helper_failed"},
	} {
		h.no.Store(x.fails)
		r, w := httptest.NewRequest(http.MethodPost, x.at, strings.NewReader(x.body)), httptest.NewRecorder()
		r.RemoteAddr = "10.8.0.9:5000"
		r.Header.Set(deviceHeader, "1")
		s.Handler().ServeHTTP(w, r)
		if text := w.Body.String(); w.Code != x.status || !strings.Contains(text, `"`+x.code+`"`) || strings.Contains(text, "/etc") || strings.Contains(text, "192.0.2.77") {
			t.Errorf("%s: %d %s", x.at, w.Code, text)
		}
	}
}
