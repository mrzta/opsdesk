package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
)

type quiet struct{} // a root helper with nothing to say

func (quiet) Call(context.Context, []string, []byte) ([]byte, error) { return []byte("{}"), nil }

func testServer(t *testing.T, auth string) *Server {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "admin.json"), []byte(`{"user":"admin"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return New(config.Config{State: dir, ActionLog: filepath.Join(dir, "actions.log"), Auth: auth}, quiet{})
}

func TestEveryChangeNeedsACSRFToken(t *testing.T) {
	h := testServer(t, "none").Handler()
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, "OTHER"} {
		w := httptest.NewRecorder()
		if h.ServeHTTP(w, httptest.NewRequest(method, "/api/v1/ops/web_interface.get", strings.NewReader("{}"))); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", method, w.Code)
		}
	}
}

func TestLargeRequests(t *testing.T) {
	s := testServer(t, "none")
	first := httptest.NewRecorder()
	s.Handler().ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/api/v1/session", nil))
	cookie := first.Result().Cookies()[0]
	for _, x := range []struct {
		at, kind     string
		size, status int
	}{
		{"/api/v1/ops/web_interface.get", "", opBodyLimit, 200}, {"/api/v1/ops/web_interface.get", "", opBodyLimit + 1, 413},
		{"/api/v1/ops/logs.send", "", 256 << 10, 200},
		{"/api/v1/files/backup", "multipart/form-data; boundary=XX", backupBodyLimit + 1, 413},
	} {
		r := httptest.NewRequest(http.MethodPost, x.at, strings.NewReader(strings.Repeat(" ", x.size)))
		r.AddCookie(cookie)
		r.Header.Set("Content-Type", x.kind)
		r.Header.Set("X-CSRF-Token", s.CookieCodec.Decode(cookie.Value).CSRF)
		w := httptest.NewRecorder()
		if s.Handler().ServeHTTP(w, r); w.Code != x.status {
			t.Errorf("%s with %d bytes: %d %s", x.at, x.size, w.Code, w.Body)
		}
	}
}

func TestStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := testServer(t, "password")
		open := func(token string) (w *httptest.ResponseRecorder, ended chan struct{}) {
			w, ended = httptest.NewRecorder(), make(chan struct{})
			r := httptest.NewRequest(http.MethodGet, "/api/stream", nil)
			r.Header.Set("Authorization", "Bearer "+token)
			go func() { s.Handler().ServeHTTP(w, r); close(ended) }()
			synctest.Wait()
			return w, ended
		}
		over := func(ended chan struct{}) bool {
			synctest.Wait()
			select {
			case <-ended:
				return true
			default:
				return false
			}
		}
		create := func() string {
			token, _, err := s.AppTokens.Create("App", "look", "", 0)
			if err != nil {
				t.Fatal(err)
			}
			return token
		}
		one := create()
		_, first := open(one)
		_, second := open(one)
		if over(first) || over(second) {
			t.Error("two at a time")
		}
		_, third := open(one)
		if !over(first) || over(second) || over(third) {
			t.Error("the third one takes the place of the first")
		}
		for _, token := range []string{create(), create()} {
			open(token)
			open(token)
		}
		if w, ended := open(create()); w.Code != http.StatusServiceUnavailable || !over(ended) {
			t.Error("more than six streams", w.Code)
		}
		time.Sleep(streamMaxLife - time.Second)
		if over(second) {
			t.Error("a stream ended too early")
		}
		s.EndStreams()
		if !over(second) || !over(third) || len(s.streams) != 0 {
			t.Error("a stream holds up a stop")
		}
	})
}

func TestCertificate(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	made := func(serial int64) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		cert := x509.Certificate{SerialNumber: big.NewInt(serial), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		private, _ := x509.MarshalPKCS8PrivateKey(key)
		_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0o600)
		_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
		_ = os.Chtimes(certFile, time.Time{}, time.Now().Add(time.Duration(serial)*time.Second))
	}
	if _, err := NewTLSConfig(certFile, keyFile); err == nil {
		t.Error("it starts without a certificate")
	}
	made(1)
	c, err := NewTLSConfig(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		change func()
		serial int64
	}{
		{func() {}, 1},
		{func() { made(2) }, 2},
		{func() { _ = os.WriteFile(certFile, []byte("half of it"), 0o600) }, 2},
		{func() { _ = os.Remove(certFile) }, 2},
		{func() { made(3) }, 3},
	} {
		step.change()
		got, err := c.GetCertificate(&tls.ClientHelloInfo{ServerName: "nas.lab.example"})
		if err != nil || got.Leaf.SerialNumber.Int64() != step.serial {
			t.Errorf("certificate %v instead of %d: %v", got.Leaf.SerialNumber, step.serial, err)
		}
	}
}
