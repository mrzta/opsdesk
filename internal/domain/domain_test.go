package domain

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

const name = "vpn.example.com"

// authority is a small one, which looks at the door of the server as the real one does.
type authority struct {
	*httptest.Server
	t      *testing.T
	root   *x509.Certificate
	key    *ecdsa.PrivateKey
	life   time.Duration
	refuse *acme.Error // instead of looking

	mu     sync.Mutex
	door   string // where the name leads
	print  string // of the account's key
	proven bool
	wrong  string
	chain  []byte
	asked  int
}

func newAuthority(t *testing.T) *authority {
	a := &authority{t: t, life: 90 * 24 * time.Hour}
	a.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	made := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(9, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, made, made, a.key.Public(), a.key)
	if err != nil {
		t.Fatal(err)
	}
	a.root, _ = x509.ParseCertificate(der)
	a.Server = httptest.NewTLSServer(a)
	t.Cleanup(a.Close)
	return a
}

func (a *authority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	w.Header().Set("Replay-Nonce", rand.Text())
	answer := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	var signed struct{ Protected, Payload string }
	_ = json.NewDecoder(r.Body).Decode(&signed)
	head, _ := base64.RawURLEncoding.DecodeString(signed.Protected)
	body, _ := base64.RawURLEncoding.DecodeString(signed.Payload)
	order := func() map[string]any {
		o := map[string]any{"status": "pending", "authorizations": []string{a.URL + "/authz"}, "finalize": a.URL + "/finalize", "identifiers": []any{map[string]string{"type": "dns", "value": name}}}
		if a.proven {
			o["status"] = "ready"
		}
		if a.chain != nil {
			o["status"], o["certificate"] = "valid", a.URL+"/cert"
		}
		return o
	}
	switch r.URL.Path {
	case "/":
		answer(200, map[string]any{"newNonce": a.URL + "/nonce", "newAccount": a.URL + "/account", "newOrder": a.URL + "/new", "meta": map[string]string{"termsOfService": a.URL + "/terms"}})
	case "/nonce":
	case "/account":
		var key struct {
			JWK struct{ X, Y string }
		}
		var said map[string]any
		if json.Unmarshal(head, &key) != nil || json.Unmarshal(body, &said) != nil || said["termsOfServiceAgreed"] != true || said["contact"] != nil {
			a.t.Errorf("the account: %s %s", head, body)
		}
		sum := sha256.Sum256(fmt.Appendf(nil, `{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, key.JWK.X, key.JWK.Y))
		a.print = base64.RawURLEncoding.EncodeToString(sum[:])
		w.Header().Set("Location", a.URL+"/account/1")
		answer(201, map[string]string{"status": "valid"})
	case "/new":
		a.asked++
		a.proven, a.wrong, a.chain = false, "", nil
		w.Header().Set("Location", a.URL+"/order")
		if !bytes.Contains(body, []byte(`"`+name+`"`)) {
			a.t.Errorf("another name: %s", body)
		}
		answer(201, order())
	case "/order":
		answer(200, order())
	case "/authz":
		status, mine := "pending", map[string]any{"type": way, "url": a.URL + "/look", "token": "token", "status": "pending"}
		if a.proven {
			status = "valid"
		}
		if a.wrong != "" {
			status = "invalid"
			mine["status"], mine["error"] = "invalid", map[string]any{"type": "urn:ietf:params:acme:error:" + a.wrong, "detail": "detail of " + a.wrong, "status": 400}
		}
		answer(200, map[string]any{"status": status, "identifier": map[string]string{"type": "dns", "value": name}, "challenges": []any{
			map[string]any{"type": "http-01", "url": a.URL + "/other", "token": "token", "status": "pending"}, mine}})
	case "/look":
		if a.refuse != nil {
			a.wrong = a.refuse.ProblemType
		} else if a.wrong = a.look(); a.wrong == "" {
			a.proven = true
		}
		answer(200, map[string]any{"type": way, "url": a.URL + "/look", "token": "token", "status": "processing"})
	case "/finalize":
		var in struct{ CSR string }
		_ = json.Unmarshal(body, &in)
		der, _ := base64.RawURLEncoding.DecodeString(in.CSR)
		request, err := x509.ParseCertificateRequest(der)
		if err != nil || !a.proven {
			a.t.Errorf("finalize without a proof, or with %v", err)
			answer(403, map[string]string{"type": "urn:ietf:params:acme:error:orderNotReady"})
			return
		}
		now := time.Now().Add(-time.Minute)
		leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), DNSNames: request.DNSNames, NotBefore: now, NotAfter: now.Add(a.life),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, a.root, request.PublicKey, a.key)
		if err != nil {
			a.t.Error(err)
		}
		a.chain = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.root.Raw})...)
		answer(200, order())
	case "/cert":
		_, _ = w.Write(a.chain)
	default:
		a.t.Errorf("asked for %s", r.URL.Path)
	}
}

// look is what RFC 8737 asks for: that protocol only, a certificate for the name alone, and the hash of the token with the account's key in it.
func (a *authority) look() string {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", a.door, &tls.Config{ServerName: name, NextProtos: []string{acme.ALPNProto}, InsecureSkipVerify: true})
	if err != nil {
		return "connection"
	}
	defer c.Close()
	got := c.ConnectionState()
	sum := sha256.Sum256([]byte("token." + a.print))
	want, _ := asn1.Marshal(sum[:])
	for _, x := range got.PeerCertificates[0].Extensions {
		if x.Id.String() == "1.3.6.1.5.5.7.1.31" && x.Critical && bytes.Equal(x.Value, want) && got.NegotiatedProtocol == acme.ALPNProto && got.PeerCertificates[0].VerifyHostname(name) == nil {
			return ""
		}
	}
	return "unauthorized"
}

// server is a Keeper with its door, as in cmd/opsdesk/serve.go.
func (a *authority) server(dir string) *Keeper {
	k := New("", "", "") // read again below, with the root that this test trusts
	k.name, k.authority, k.dir, k.http, k.roots = name, a.URL, dir, a.Client(), x509.NewCertPool()
	k.roots.AddCert(a.root)
	k.read()
	k.Opened(true)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Proto) }))
	s.Config.TLSConfig = k.TLS(&tls.Config{MinVersion: tls.VersionTLS12})
	go func() { _ = s.Config.ServeTLS(s.Listener, "", "") }()
	a.t.Cleanup(func() { _ = s.Config.Close() })
	a.mu.Lock()
	a.door = s.Listener.Addr().String()
	a.mu.Unlock()
	return k
}

// visit is a browser that trusts the authority.
func (a *authority) visit(host string) (string, error) {
	roots := x509.NewCertPool()
	roots.AddCert(a.root)
	c := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: host}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", a.door)
	}}}
	defer c.CloseIdleConnections()
	r, err := c.Get("https://" + name)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	text, _ := io.ReadAll(r.Body)
	return string(text), nil
}

func until(t *testing.T, what string, is func() bool) {
	t.Helper()
	for range 500 {
		if is() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(what)
}

func TestCertificate(t *testing.T) {
	a, dir := newAuthority(t), filepath.Join(t.TempDir(), "domain")
	k := a.server(dir)
	if s := k.State(); s.Name != name || s.URL != "" || s.Problem != "" {
		t.Errorf("before: %+v", s)
	}
	if _, err := a.visit(name); err == nil {
		t.Error("it answers without a certificate")
	}
	ctx, stop := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { k.Run(ctx); close(ended) }()
	until(t, "no certificate", func() bool { return k.URL() == "https://"+name })
	if got, err := a.visit(name); got != "HTTP/2.0" {
		t.Errorf("a browser: %q %v", got, err)
	}
	for _, other := range []string{"other.example.com", "192.0.2.1", ""} { // it does not say what this server is
		c, err := tls.Dial("tcp", a.door, &tls.Config{ServerName: other, InsecureSkipVerify: true})
		if err == nil {
			c.Close()
			t.Errorf("%q sees a certificate", other)
		}
	}
	if c, err := tls.Dial("tcp", a.door, &tls.Config{ServerName: name, NextProtos: []string{acme.ALPNProto}, InsecureSkipVerify: true}); err == nil {
		c.Close()
		t.Error("the proof is still there")
	}
	if s := k.State(); s.Problem != "" || s.Busy || s.Next != 0 || time.Until(time.Unix(s.Until, 0)) < 89*24*time.Hour {
		t.Errorf("after: %+v", s)
	}
	stop()
	<-ended

	for _, f := range []string{"cert.pem", "account.pem", "domain.json"} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, st, err)
		}
	}
	// The next start has it already, and asks nobody.
	k = a.server(dir)
	if wait := k.wait(time.Now()); k.URL() == "" || wait < 59*24*time.Hour || wait > 61*24*time.Hour || a.asked != 1 {
		t.Errorf("started again: %q, the next one in %v, asked %d times", k.URL(), wait, a.asked)
	}
	if k.Ending() != 0 {
		t.Error("it ends already")
	}
	// It is only for this name, and from this authority.
	for _, x := range [][2]string{{"other.example.com", a.URL}, {name, LetsEncrypt}} {
		if s := New(x[0], x[1], dir).State(); s.Until != 0 || s.URL != "" {
			t.Errorf("%v: %+v", x, s)
		}
	}
	// One of an authority that browsers do not know is no address for anybody.
	if s := New(name, a.URL, dir).State(); s.URL != "" || !strings.Contains(s.Problem, "do not trust") {
		t.Errorf("a test authority: %+v", s)
	}
	k.Opened(false)
	if s := k.State(); s.URL != "" || !strings.Contains(s.Problem, "port 443") || k.URL() != "" {
		t.Errorf("the port is taken: %+v", s)
	}
	if _, problem := k.Again(); !strings.Contains(problem, "port 443") {
		t.Errorf("asked again without the port: %q", problem)
	}
	k.Run(t.Context()) // it ends at once
}

// A certificate that is good for long is not asked for a second time, however often somebody presses the button.
func TestAgain(t *testing.T) {
	a := newAuthority(t)
	k := a.server(filepath.Join(t.TempDir(), "domain"))
	go k.Run(t.Context())
	until(t, "no certificate", func() bool { return k.Leads() != "" })
	k.again <- struct{}{} // it was on its way when the certificate came
	for range 10 {
		if minutes, problem := k.Again(); minutes != 0 || problem != "" {
			t.Fatal(minutes, problem)
		}
	}
	until(t, "it was not looked at", func() bool { return len(k.again) == 0 })
	time.Sleep(50 * time.Millisecond)
	if a.asked != 1 || len(k.note.Tried) != 1 {
		t.Errorf("asked %d times, %v", a.asked, k.note.Tried)
	}
}

// A disk that is full takes nothing away: the old file stays whole, and the new certificate counts until the next start.
func TestFullDisk(t *testing.T) {
	a, dir := newAuthority(t), t.TempDir()
	k := a.server(dir)
	k.try(t.Context())
	first := k.cert.Leaf.SerialNumber
	was, _ := os.ReadFile(k.certFile())
	if err := os.Remove(k.certFile()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(k.certFile(), "in the way"), 0o700); err != nil { // nothing can be put there now
		t.Fatal(err)
	}
	k.try(t.Context())
	if k.Leads() == "" || k.State().Problem != "" || k.cert.Leaf.SerialNumber.Cmp(first) == 0 || k.wait(time.Now()) < 24*time.Hour || len(was) == 0 {
		t.Errorf("not saved, and so not used: %+v", k.State())
	}
}

func TestRenewal(t *testing.T) {
	a := newAuthority(t)
	a.life = 45 * 24 * time.Hour
	k := a.server(t.TempDir())
	k.try(t.Context())
	first := k.cert.Leaf.SerialNumber
	end := k.cert.Leaf.NotAfter
	for left, want := range map[time.Duration]bool{16 * 24 * time.Hour: false, 14 * 24 * time.Hour: true, -time.Hour: true} {
		if now := k.wait(end.Add(-left)) == 0; now != want {
			t.Errorf("with %v left it asks: %v", left, now)
		}
	}
	// A renewal that fails takes nothing away.
	a.refuse = &acme.Error{ProblemType: "connection"}
	k.try(t.Context())
	if _, err := a.visit(name); err != nil || k.URL() == "" || k.Leads() != "" || k.State().Problem == "" || k.cert.Leaf.SerialNumber.Cmp(first) != 0 {
		t.Errorf("after a failure: %v %+v", err, k.State())
	}
	a.refuse = nil
	k.try(t.Context())
	if _, err := a.visit(name); err != nil || k.State().Problem != "" || k.cert.Leaf.SerialNumber.Cmp(first) == 0 {
		t.Errorf("renewed: %v %+v", err, k.State())
	}
	// Past its end nobody is sent there, and shortly before the owner hears of it.
	a.life = 10 * time.Second
	k.try(t.Context())
	if k.URL() != "" || k.Leads() != "" || k.Ending() == 0 || k.State().Until == 0 {
		t.Errorf("at the end: %q %d", k.URL(), k.Ending())
	}
}

func TestFailures(t *testing.T) {
	a, dir := newAuthority(t), t.TempDir()
	k := a.server(dir)
	for kind, want := range map[string]string{"dns": "A record", "connection": "TCP 443", "tls": "no proxy", "unauthorized": "no proxy", "caa": "CAA"} {
		a.refuse = &acme.Error{ProblemType: kind}
		if k.try(t.Context()); !strings.Contains(k.State().Problem, want) || !strings.Contains(k.State().Problem, "(Let's Encrypt says: detail of "+kind+")") {
			t.Errorf("%s: %s", kind, k.State().Problem)
		}
	}
	// The name leads to another server.
	a.refuse = nil
	other := httptest.NewTLSServer(http.NotFoundHandler())
	defer other.Close()
	a.door = other.Listener.Addr().String()
	if k.try(t.Context()); k.State().Problem == "" || k.URL() != "" {
		t.Errorf("another server: %+v", k.State())
	}
	// The installer reads the same from the file, and the owner can not ask too often, not by a new start either.
	if s := New(name, a.URL, dir).State(); s.Problem != k.State().Problem || s.Next == 0 {
		t.Errorf("read: %+v", s)
	}
	if minutes, _ := k.Again(); minutes == 0 || k.wait(time.Now()) < 40*time.Minute {
		t.Errorf("again at once, the next in %v", k.wait(time.Now()))
	}
	if k = a.server(dir); k.wait(time.Now()) < 40*time.Minute {
		t.Errorf("a new start asks in %v", k.wait(time.Now()))
	}
	// Nobody there at all.
	a.Close()
	if k.try(t.Context()); !strings.Contains(k.State().Problem, "did not answer") {
		t.Error(k.State().Problem)
	}
	// Stopped in the middle: that says nothing about the name.
	k.note.Problem, k.note.Failed = "", 0
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if k.try(ctx); k.State().Problem != "" || k.State().Busy {
		t.Errorf("stopped: %+v", k.State())
	}
}

func TestPauses(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ago := func(d time.Duration) int64 { return now.Add(-d).Unix() }
	for _, x := range []struct {
		failed int
		tried  []int64
		want   time.Duration
	}{
		{0, nil, 0},
		{0, []int64{ago(time.Minute)}, 0}, // started again
		{1, []int64{ago(time.Minute)}, 14 * time.Minute},
		{3, []int64{ago(20 * time.Minute)}, 40 * time.Minute},
		{9, []int64{ago(time.Hour)}, 11 * time.Hour},
		{0, []int64{ago(50 * time.Minute), ago(4 * time.Minute), ago(3 * time.Minute), ago(2 * time.Minute)}, 10 * time.Minute},
		{0, []int64{ago(70 * time.Minute), ago(4 * time.Minute), ago(3 * time.Minute), ago(2 * time.Minute)}, 0},
		{0, []int64{ago(-time.Hour), ago(-time.Hour), ago(-time.Hour), ago(-time.Hour)}, 0}, // the clock was wrong
		{2, []int64{ago(-9000 * time.Hour)}, 0},
	} {
		k := New("", "", "")
		k.note.Failed, k.note.Tried = x.failed, x.tried
		if got := k.wait(now); got != x.want {
			t.Errorf("%+v: %v", x, got)
		}
	}
}

func TestNoName(t *testing.T) {
	var none *Keeper
	for _, k := range []*Keeper{none, New("", LetsEncrypt, "/nowhere")} {
		k.Opened(false)
		k.Run(t.Context())
		if k.URL() != "" || k.State() != (State{}) || k.Ending() != 0 {
			t.Error("a server without a name has one")
		}
	}
	if s := Why(errors.New("x"), name); !strings.Contains(s, "did not answer") {
		t.Error(s)
	}
}
