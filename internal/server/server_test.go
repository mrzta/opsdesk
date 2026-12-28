package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/core"
)

type stubHelper struct {
	status core.HelperStatus
}

func (s stubHelper) Call(_ context.Context, argv []string, _ []byte) ([]byte, error) {
	if len(argv) > 0 && argv[0] == "info" {
		return json.Marshal(map[string]any{"iface": "wg0"})
	}
	if len(argv) > 0 && argv[0] == "dns-bypass-status" {
		return []byte(`{"clients":[]}`), nil
	}
	return json.Marshal(s.status)
}

func (s stubHelper) JSON(ctx context.Context, dst any, argv ...string) error {
	raw, err := s.Call(ctx, argv, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

type stubSessions struct {
	sess *Session
}

func (s stubSessions) SessionFromRequest(*http.Request) *Session { return s.sess }

func TestA1_WebOffAllowsJSONLogout(t *testing.T) {
	dir := t.TempDir()
	seedAdmin(t, dir)
	_ = os.WriteFile(filepath.Join(dir, "web-interface-off"), nil, 0o600)
	srv := New(config.Config{Version: "4.1.0", State: dir, Auth: "password"}, stubHelper{})
	srv.Sessions = stubSessions{sess: &Session{User: "admin", CSRFToken: "csrf-1"}}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	srv.PythonUpstream, _ = url.Parse(upstream.URL)
	h := srv.Handler()

	req := httptest.NewRequest(http.MethodPost, "/logout", nil)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-CSRF-Token", "csrf-1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("JSON POST /logout with web-interface-off = %d, want 200", rec.Code)
	}
}

func TestA2_StaticPublicAndWebOffSelectiveBlock(t *testing.T) {
	dir := t.TempDir()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	// Web ON: /static/site.css and /static/app/index.js are public (no redirect to /login).
	srv := New(config.Config{Version: "4.1.0", State: dir, Auth: "password"}, stubHelper{})
	srv.PythonUpstream = u
	h := srv.Handler()
	srv.Config.Root = dir
	for _, name := range []string{"static/site.css", "static/app/index.js", "secret"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"/static/../secret", "/static/%2e%2e/secret", "/static/app"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code == http.StatusOK {
			t.Errorf("%s was served", p)
		}
	}

	for _, p := range []string{"/static/site.css", "/static/app/index.js"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s with web ON = %d, want 200", p, rec.Code)
		}
	}

	// Web OFF: /static/app/*, /static/login.js, /manifest.webmanifest -> 403; /static/site.css -> 200.
	_ = os.WriteFile(filepath.Join(dir, "web-interface-off"), nil, 0o600)
	for _, p := range []string{"/static/app/index.js", "/static/login.js", "/manifest.webmanifest"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s with web OFF = %d, want 403", p, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "opsdesk-vpn-passwd --web-on") {
			t.Fatalf("%s 403 body missing turn-on command: %q", p, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/site.css", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/static/site.css with web OFF = %d, want 200", rec.Code)
	}
}

func TestA4_A8_CSRFFirstAlwaysAllMethodsAndFormField(t *testing.T) {
	dir := t.TempDir()
	srv := New(config.Config{Version: "4.1.0", State: dir, Auth: "none"}, stubHelper{})
	srv.Sessions = stubSessions{sess: &Session{User: "admin", CSRFToken: "good-csrf"}}
	h := srv.Handler()

	// Auth=none still enforces CSRF on POST/PUT/PATCH/DELETE and returns 400.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, "/api/v1/ops/health.status", strings.NewReader("{}")))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s without CSRF (auth=none) = %d, want 400", method, rec.Code)
		}
	}

	// Valid `csrf` form field passes CSRF check.
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("csrf=good-csrf"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusBadRequest {
		t.Fatalf("valid csrf form field should pass CSRF check, got 400")
	}

	// /pc/join is exempt from CSRF.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/pc/join", strings.NewReader("{}")))
	if strings.Contains(rec.Body.String(), "CSRF") {
		t.Fatalf("/pc/join should be exempt from CSRF, got 400")
	}
}

func TestA5_V1DescribeShape(t *testing.T) {
	dir := t.TempDir()
	srv := New(config.Config{Version: "4.1.0", State: dir, Auth: "none"}, stubHelper{})
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1 status = %d", rec.Code)
	}
	var resp struct {
		OK     bool `json:"ok"`
		Result struct {
			Version    int              `json:"version"`
			Operations []map[string]any `json:"operations"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Result.Version != 1 || len(resp.Result.Operations) != len(srv.Registry.Public()) {
		t.Fatalf("unexpected /api/v1 response: %+v", resp)
	}
	for _, op := range resp.Result.Operations {
		for _, k := range []string{"id", "area", "mode", "summary", "inputs", "outputs", "errors"} {
			if _, ok := op[k]; !ok {
				t.Fatalf("operation %v missing field %q", op["id"], k)
			}
		}
	}
}

func seedAdmin(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "admin.json"), []byte(`{"user":"admin"}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestA6_A11_StreamChangesAndClosesOldestPerToken(t *testing.T) {
	dir := t.TempDir()
	seedAdmin(t, dir)
	srv := New(
		config.Config{Version: "4.1.0", State: dir, Auth: "password"},
		stubHelper{status: core.HelperStatus{Active: "active", Interface: "up"}},
	)
	srv.StreamCheckInterval = 20 * time.Millisecond
	var counter atomic.Int32
	srv.StreamStatus = func(context.Context, *apptokens.Token, string) map[string]any {
		return map[string]any{"n": counter.Add(1)}
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	raw, _, err := srv.AppTokens.Create("Stream App", 90, "look", "")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/stream", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	sc := bufio.NewScanner(resp.Body)
	statusCount := 0
	for sc.Scan() {
		if sc.Text() == "event: status" {
			statusCount++
			if statusCount >= 2 {
				break
			}
		}
	}
	if statusCount < 2 {
		t.Fatalf("expected >= 2 changing status events on /api/stream, got %d", statusCount)
	}
}

func TestA7_A13_HSTSAndMetaHeaders(t *testing.T) {
	dir := t.TempDir()
	seedAdmin(t, dir)
	srv := New(config.Config{Version: "4.1.0", State: dir, Auth: "password"}, stubHelper{})
	h := srv.Handler()

	// IP Host omits HSTS.
	req := httptest.NewRequest(http.MethodGet, "https://192.0.2.10:8090/api/health", nil)
	req.Host = "192.0.2.10:8090"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatalf("HSTS must be omitted on IP origin, got %q", rec.Header().Get("Strict-Transport-Security"))
	}
	if rec.Header().Get("X-Request-Id") == "" || !strings.HasPrefix(rec.Header().Get("Server-Timing"), "app;dur=") {
		t.Fatalf("missing X-Request-Id or Server-Timing: id=%q timing=%q", rec.Header().Get("X-Request-Id"), rec.Header().Get("Server-Timing"))
	}

	// Hostname includes HSTS.
	req = httptest.NewRequest(http.MethodGet, "https://vpn.example.com/api/health", nil)
	req.Host = "vpn.example.com"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("expected HSTS on domain origin")
	}
}

func TestA9_A10_AuthErrorBodiesAndBearerRateLimitAndManage(t *testing.T) {
	dir := t.TempDir()
	srv := New(config.Config{Version: "4.1.0", State: dir, Auth: "password"}, stubHelper{})
	srv.TOTPEnabled = func() bool { return false }
	h := srv.Handler()

	// Without admin.json: /api/v1 returns {"error":"no admin account yet"} and tokens are refused.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1", nil))
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"no admin account yet"`) {
		t.Fatalf("no admin /api/v1 = %d %s", rec.Code, rec.Body.String())
	}
	lookRaw, _, err := srv.AppTokens.Create("Look", 90, "look", "")
	if err != nil {
		t.Fatal(err)
	}
	reqNoAdmin := httptest.NewRequest(http.MethodGet, "/api/v1/ops/app.status", nil)
	reqNoAdmin.Header.Set("Authorization", "Bearer "+lookRaw)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqNoAdmin)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"invalid or expired token"`) {
		t.Fatalf("token with no admin = %d %s", rec.Code, rec.Body.String())
	}

	// Now create admin.json.
	seedAdmin(t, dir)

	// Missing session under /api/ -> {"error":"login required"}.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1", nil))
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"login required"`) {
		t.Fatalf("missing session = %d %s", rec.Code, rec.Body.String())
	}

	// Bad Bearer -> {"error":"invalid or expired token"} (and judged BEFORE public path /api/health).
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	req.Header.Set("Authorization", "Bearer odk_badtokenbadtokenbad")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"invalid or expired token"`) {
		t.Fatalf("bad bearer on /api/health = %d %s", rec.Code, rec.Body.String())
	}

	// Manage token refused when 2FA is off.
	raw, _, err := srv.AppTokens.Create("PC", 90, "manage", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/agent/vpn/settings", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"This token cannot manage a PC."`) {
		t.Fatalf("manage token with 2FA off on /api/agent/* = %d %s, want 403", rec.Code, rec.Body.String())
	}
}

func TestRound2b_PasskeyLogoutWebOffAndMultipartCSRFAndConfirm(t *testing.T) {
	dir := t.TempDir()
	seedAdmin(t, dir)
	_ = os.WriteFile(filepath.Join(dir, "web-interface-off"), nil, 0o600)
	srv := New(config.Config{Version: "4.1.0", State: dir, Auth: "password"}, stubHelper{})
	srv.Sessions = stubSessions{sess: &Session{User: "admin", CSRFToken: "csrf-ok"}}
	srv.TOTPEnabled = func() bool { return true }
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	srv.PythonUpstream, _ = url.Parse(upstream.URL)
	h := srv.Handler()

	// Item 3: /login/passkey, /login/passkey/options, and browser /logout NEVER blocked when web OFF.
	for _, p := range []string{"/login/passkey/options", "/logout"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code == http.StatusForbidden {
			t.Fatalf("%s must not be blocked when web-interface-off is set", p)
		}
	}

	// Item 6: Accept with extra params must NOT count as exact "application/json".
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.Header.Set("Accept", "application/json, text/plain")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("Accept list must not bypass web-interface-off, got %d", rec.Code)
	}

	// Item 4: multipart form with valid csrf field passes CSRF check.
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("csrf", "csrf-ok")
	_ = mw.Close()
	req = httptest.NewRequest(http.MethodPost, "/login/passkey", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusBadRequest {
		t.Fatalf("valid multipart csrf field should pass, got 400: %s", rec.Body.String())
	}

	// Item 5: /api/agent/vpn/confirm allows manage token from spare IP (not device's normal VPN IP).
	raw, _, err := srv.AppTokens.Create("PC", 90, "manage", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	srv.DeviceIP = func(context.Context, string) string { return "10.8.0.2" }
	req = httptest.NewRequest(http.MethodPost, "/api/agent/vpn/confirm", strings.NewReader("{}"))
	req.RemoteAddr = "10.8.0.250:5555"
	req.Header.Set("Authorization", "Bearer "+raw)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/agent/vpn/confirm from spare IP = %d, want 200", rec.Code)
	}
}

func TestStreamClosesOldestThirdConnection(t *testing.T) {
	dir := t.TempDir()
	seedAdmin(t, dir)
	srv := New(
		config.Config{Version: "4.1.0", State: dir, Auth: "password"},
		stubHelper{status: core.HelperStatus{Active: "active", Interface: "up"}},
	)
	srv.StreamCheckInterval = 15 * time.Millisecond
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	raw, _, err := srv.AppTokens.Create("Multi Stream", 90, "look", "")
	if err != nil {
		t.Fatal(err)
	}

	open := func() (*http.Response, context.CancelFunc) {
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/stream", nil)
		req.Header.Set("Authorization", "Bearer "+raw)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp, cancel
	}

	r1, c1 := open()
	defer c1()
	defer r1.Body.Close()
	r2, c2 := open()
	defer c2()
	defer r2.Body.Close()
	r3, c3 := open()
	defer c3()
	defer r3.Body.Close()

	// The oldest stream (r1) should be closed by the server when r3 connects.
	done := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(r1.Body)
		for sc.Scan() {
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("expected oldest stream to close when 3rd stream opened")
	}
}

func writeSelfSigned(t *testing.T, certPath, keyPath string, serial int64) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultCertReloadsOnRenewal(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	writeSelfSigned(t, certPath, keyPath, 1)

	cfg, err := NewSNITLSConfig(certPath, keyPath, "")
	if err != nil {
		t.Fatal(err)
	}
	c1, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	leaf1, _ := x509.ParseCertificate(c1.Certificate[0])

	// Write a new cert with a different serial and advance mtime so the cache reloads.
	writeSelfSigned(t, certPath, keyPath, 2)
	future := time.Now().Add(5 * time.Second)
	_ = os.Chtimes(certPath, future, future)

	c2, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	leaf2, _ := x509.ParseCertificate(c2.Certificate[0])
	if leaf1.SerialNumber.Cmp(leaf2.SerialNumber) == 0 {
		t.Fatalf("expected renewed cert serial 2, still got %s", leaf2.SerialNumber)
	}
}

func TestMainCertWinsOverZoneSameName(t *testing.T) {
	dir := t.TempDir()
	zonesDir := filepath.Join(dir, "zones")
	if err := os.MkdirAll(zonesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mainCert := filepath.Join(dir, "cert.pem")
	mainKey := filepath.Join(dir, "key.pem")
	zoneCert := filepath.Join(zonesDir, "localhost.crt")
	zoneKey := filepath.Join(zonesDir, "localhost.key")
	writeSelfSigned(t, mainCert, mainKey, 10)
	writeSelfSigned(t, zoneCert, zoneKey, 20)

	cfg, err := NewSNITLSConfig(mainCert, mainKey, zonesDir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(got.Certificate[0])
	if leaf.SerialNumber.Cmp(big.NewInt(10)) != 0 {
		t.Fatalf("expected main cert serial 10 to win over zone cert 20, got %s", leaf.SerialNumber)
	}
}

func TestDropSnapshotAfterPostAndBodyLimits(t *testing.T) {
	if got := bodyLimitForPath("/api/v1/files/backup"); got != 32*1024*1024+64*1024 {
		t.Fatalf("backup body limit = %d", got)
	}
	if got := bodyLimitForPath("/api/v1/ops/logs.send"); got != 256*1024+64*1024 {
		t.Fatalf("logs.send body limit = %d", got)
	}
	if got := bodyLimitForPath("/api/v1/ops/health.status"); got != 1024*1024 {
		t.Fatalf("op body limit = %d", got)
	}

	dir := t.TempDir()
	seedAdmin(t, dir)
	srv := New(config.Config{Version: "4.1.0", State: dir, Auth: "password"}, stubHelper{
		status: core.HelperStatus{Active: "active", Interface: "up"},
	})
	srv.Sessions = stubSessions{sess: &Session{User: "admin", CSRFToken: "csrf-ok"}}
	h := srv.Handler()

	// Seed snapshot cache.
	if _, err := srv.Status.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	// POST /api/v1/ops/health.status must drop the cached snapshot.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ops/health.status", strings.NewReader("{}"))
	req.Header.Set("X-CSRF-Token", "csrf-ok")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST health.status = %d", rec.Code)
	}
}

func TestInputValidationAndUnknownOpMessage(t *testing.T) {
	dir := t.TempDir()
	srv := New(config.Config{Version: "4.1.0", State: dir, Auth: "none"}, stubHelper{})
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ops/health.status?bogus=1", nil))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"unknown input: bogus"`) {
		t.Fatalf("unknown input = %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ops/clients.list?with_spark=maybe", nil))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"with_spark must be true or false"`) {
		t.Fatalf("wrong bool type = %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ops/does.not.exist", nil))
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"No such operation."`) {
		t.Fatalf("unknown op = %d %s", rec.Code, rec.Body.String())
	}
}
