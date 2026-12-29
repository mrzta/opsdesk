package probe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wintray/brand"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCheckOKAndNotOpsDesk(t *testing.T) {
	good := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/login" {
			t.Errorf("asked %q, want /login", r.URL.Path)
		}
		_, _ = w.Write([]byte(`<html><body><h1>Sign in to OpsDesk</h1></body></html>`))
	}))
	defer good.Close()
	if f := check(context.Background(), good.URL, good.Client().Transport); f != nil {
		t.Fatalf("good server = %v", f)
	}
	// With its web interface off a server only answers data.
	data := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "application/json" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"csrf":"abc","no_admin":false,"passkeys":false}`))
	}))
	defer data.Close()
	if f := check(context.Background(), data.URL, data.Client().Transport); f != nil {
		t.Fatalf("a server without web pages = %v", f)
	}
	sum := sha256.Sum256(good.Certificate().Raw)
	if f := Check(context.Background(), good.URL, strings.ToUpper(hex.EncodeToString(sum[:]))); f != nil {
		t.Fatalf("the accepted certificate = %v", f)
	}
	if f := Check(context.Background(), good.URL, strings.Repeat("ab", 32)); f == nil || f.Kind != BadCertificate {
		t.Fatalf("another certificate = %v", f)
	}

	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body>hello</body></html>`))
	}))
	defer other.Close()
	if f := check(context.Background(), other.URL, other.Client().Transport); f == nil || f.Kind != NotOpsDesk || !strings.Contains(f.Reason, brand.This.Name) {
		t.Fatalf("other server = %+v", f)
	}

	// Default certificate checks refuse a self-signed certificate.
	if f := check(context.Background(), good.URL, nil); f == nil || f.Kind != BadCertificate {
		t.Fatalf("untrusted certificate = %+v", f)
	}

	cross := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.invalid/login", http.StatusFound)
	}))
	defer cross.Close()
	if f := check(context.Background(), cross.URL, cross.Client().Transport); f == nil || f.Kind != NotOpsDesk {
		t.Fatalf("cross-host redirect = %+v", f)
	}
}

func TestCheckClassifications(t *testing.T) {
	cases := []struct {
		name string
		err  error
		kind Kind
	}{
		{"dns not found", &net.DNSError{Err: "no such host", Name: "missing.invalid", IsNotFound: true}, NameNotFound},
		{"dns temporary", &net.DNSError{Err: "server misbehaving", Name: "host.invalid", IsTemporary: true}, NoAnswer},
		{"timeout", &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}, NoAnswer},
		{"refused", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, NoAnswer},
	}
	for _, c := range cases {
		origin := "https://opsdesk.example.com:8090"
		f := check(context.Background(), origin, roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, c.err
		}))
		if f == nil || f.Kind != c.kind || f.Reason == "" {
			t.Errorf("%s = %+v, want kind %d", c.name, f, c.kind)
		}
	}

	slow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
	}))
	defer slow.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if f := check(ctx, slow.URL, slow.Client().Transport); f == nil || !strings.Contains(f.Reason, "did not answer") {
		t.Fatalf("cancelled = %+v", f)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }
