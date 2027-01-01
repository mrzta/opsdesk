package container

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
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/root"
)

// sandbox is a container in a folder. The owners are noted, because only root can change them.
func sandbox(t *testing.T) (*container, map[string]string) {
	c := &container{Helper: root.Sandbox(t.TempDir()), cfg: config.Config{Auth: "password", AppPort: 8090, BindAddresses: []string{"127.0.0.1"}}}
	owners := map[string]string{}
	chown = func(path string, uid, gid int) error {
		name, _ := filepath.Rel(filepath.Dir(c.State), path)
		owners[filepath.ToSlash(name)] = fmt.Sprintf("%d:%d", uid, gid)
		return nil
	}
	t.Cleanup(func() { chown = os.Lchown })
	if err := os.MkdirAll(filepath.Join(c.Run, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	return c, owners
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(text), 0o600)); err != nil {
		t.Fatal(err)
	}
}

func TestPrepare(t *testing.T) {
	c, owners := sandbox(t)
	t.Setenv("OPSDESK_HOST_IP", "192.0.2.7/24")
	for _, name := range []string{"network.json", "backups/one.tar.gz", "dns/zone.conf", "clients.json", "tls/zones/a.example.crt"} {
		write(t, c.state(name), "x")
	}
	bind, err := c.prepare()
	if err != nil || !slices.Equal(bind, []string{"127.0.0.1"}) || readText(bindFile(c.Helper)) != "127.0.0.1\n" ||
		readText(filepath.Join(c.Run, "opsdesk.pid")) != strconv.Itoa(os.Getpid()) {
		t.Fatal(bind, err)
	}
	for path, want := range map[string]string{
		"state": "0:10001", "log": "0:10001", "log/actions.log": "0:10001",
		"state/tls/key.pem": "10001:10001", "state/tls/cert.pem": "10001:10001", "state/tls/zones/a.example.crt": "10001:10001",
		"state/master.key": "10001:10001", "state/setup-token": "10001:10001", "state/clients.json": "10001:10001",
		"state/network.json": "", "state/backups": "", "state/backups/one.tar.gz": "", "state/dns/zone.conf": "",
	} {
		if owners[path] != want {
			t.Errorf("%s belongs to %q, not %q", path, owners[path], want)
		}
	}
	if runtime.GOOS != "windows" {
		for path, want := range map[string]os.FileMode{
			c.State: os.ModeDir | os.ModeSticky | 0o770, c.Log: os.ModeDir | os.ModeSticky | 0o770, c.Etc: os.ModeDir | 0o700, c.WG: os.ModeDir | 0o700,
			c.state("tls"): os.ModeDir | 0o700, c.state("tls/key.pem"): 0o600, c.state("tls/cert.pem"): 0o644,
			c.state("master.key"): 0o600, c.state("setup-token"): 0o600,
			filepath.Join(c.Log, "actions.log"): 0o660,
		} {
			if st, err := os.Stat(path); err != nil || st.Mode() != want {
				t.Errorf("%s: %v, not %v (%v)", path, st.Mode(), want, err)
			}
		}
	}

	cert, err := certificate(c.Helper)
	if err != nil {
		t.Fatal(err)
	}
	if days := cert.NotAfter.Sub(cert.NotBefore).Hours() / 24; cert.PublicKeyAlgorithm != x509.ECDSA || days != 7300 || cert.IsCA || cert.KeyUsage != x509.KeyUsageDigitalSignature ||
		!slices.Equal(cert.DNSNames, []string{hostName()}) || fmt.Sprint(cert.IPAddresses) != "[192.0.2.7 127.0.0.1]" {
		t.Error(cert.PublicKeyAlgorithm, days, cert.DNSNames, cert.IPAddresses)
	}

	// The next start changes none of it.
	keep := []string{"tls/cert.pem", "tls/key.pem", "master.key", "setup-token"}
	before := map[string]string{}
	for _, name := range keep {
		before[name] = readText(c.state(name))
	}
	if _, err := c.prepare(); err != nil {
		t.Fatal(err)
	}
	for _, name := range keep {
		if readText(c.state(name)) != before[name] || before[name] == "" {
			t.Errorf("%s changed", name)
		}
	}

	c.cfg.Auth = "none"
	if _, err := c.prepare(); err == nil || !strings.HasPrefix(err.Error(), "refusing to start") {
		t.Error("no sign-in on the network:", err)
	}
	t.Setenv("OPSDESK_WEB_IP", "127.0.0.1")
	if _, err := c.prepare(); err != nil {
		t.Error(err)
	}
	c.cfg.Domain = "vpn.example.com" // people come there from the internet
	if _, err := c.prepare(); err == nil || !strings.HasPrefix(err.Error(), "refusing to start") {
		t.Error("no sign-in at the name:", err)
	}
}

// Root opens the port, and another process answers there.
func TestDoor(t *testing.T) {
	if os.Getenv(doorsAre) != "" { // that process
		l := Doors()
		if len(l) != 2 {
			t.Fatal("no two ports: ", l)
		}
		conn, err := l[1].Accept()
		if err == nil {
			_, err = conn.Write([]byte("here"))
			err = errors.Join(err, conn.Close())
		}
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	c, _ := sandbox(t)
	two := []string{"127.0.0.1", "127.0.0.2"}
	if c.doors(two, "0") != nil || Doors() != nil {
		t.Error("a port without a name")
	}
	c.cfg.Domain = "vpn.example.com"
	files := c.doors(two, "0")
	if len(files) != 2 {
		t.Fatal("no two ports: ", files)
	}
	defer files[0].Close()
	defer files[1].Close()
	mine, err := net.FileListener(files[1])
	if err != nil {
		t.Fatal(err)
	}
	at := mine.Addr().String()
	mine.Close()
	_, port, _ := net.SplitHostPort(at)
	if one := c.doors(two, port); len(one) != 1 { // the VPN and the other address go on
		t.Errorf("with one port that is taken: %v", one)
	} else {
		one[0].Close()
	}
	web := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDoor$") //nolint:gosec // this test
	web.Env, web.ExtraFiles, web.Stderr = append(os.Environ(), doorsAre+"=2"), files, os.Stderr
	if err := web.Start(); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", at)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if said, err := io.ReadAll(conn); string(said) != "here" || err != nil {
		t.Errorf("%q %v", said, err)
	}
	if err := web.Wait(); err != nil {
		t.Error(err)
	}
}

func TestMasterKey(t *testing.T) {
	secret, own := strings.Repeat("s", 32), strings.Repeat("o", 32)
	for _, x := range []struct{ secret, own, wantLent, wantOwn string }{
		{"", "", "", "new"}, {"", own, "", own}, {secret, "", secret, ""}, {secret, own, "", own}, {"short", "", "", "new"},
	} {
		c, _ := sandbox(t)
		write(t, c.state("tls/x"), "")
		lent := filepath.Join(c.Run, "opsdesk-master.key")
		write(t, lent, "from the last start")
		if x.secret != "" {
			write(t, filepath.Join(c.Run, "secrets", "opsdesk_master_key"), x.secret)
		}
		if x.own != "" {
			write(t, c.state("master.key"), x.own)
		}
		if err := c.masterKey(); err != nil {
			t.Fatal(err)
		}
		gotOwn := readText(c.state("master.key"))
		if x.wantOwn == "new" && len(gotOwn) == 32 {
			gotOwn = "new"
		}
		if got := readText(lent); got != x.wantLent || gotOwn != x.wantOwn {
			t.Errorf("%+v: lent %q, own %q", x, got, gotOwn)
		}
	}
}

// Half a key or half a certificate would be read at every start after that. And root writes in a folder of the web interface, so never through a link.
func TestAllOfAFileOrNothing(t *testing.T) {
	c, _ := sandbox(t)
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	write(t, c.state("tls/x"), "")
	for _, name := range []string{"master.key", "setup-token"} {
		if err := os.Symlink(elsewhere, c.state(name)); err != nil {
			t.Skip("no links here:", err)
		}
	}
	if err := errors.Join(c.masterKey(), c.setupLink(nil)); err != nil {
		t.Fatal(err)
	}
	if exists(elsewhere) || len(readText(c.state("master.key"))) != 32 || len(readText(c.state("setup-token"))) != 49 {
		t.Errorf("written through a link: %q", readText(elsewhere))
	}
	// What can not be finished leaves what was there.
	old := chown
	chown = func(string, int, int) error { return errors.New("no") }
	err := errors.Join(keep(c.state("tls/x"), []byte("new"), 0o600), c.certificate())
	chown = old
	left, _ := os.ReadDir(c.state("tls"))
	if err == nil || len(left) != 1 || readText(c.state("tls/x")) != "" {
		t.Errorf("%v: %v %q", err, left, readText(c.state("tls/x")))
	}
}

func TestFetch(t *testing.T) {
	data := []byte("a backup")
	sum := sha256.Sum256(data)
	right := hex.EncodeToString(sum[:])
	serve := func(w http.ResponseWriter, r *http.Request) {
		if to := r.URL.Query().Get("to"); to != "" {
			http.Redirect(w, r, to, http.StatusFound)
			return
		}
		_, _ = w.Write(data)
	}
	plain, secure := httptest.NewServer(http.HandlerFunc(serve)), httptest.NewTLSServer(http.HandlerFunc(serve))
	defer plain.Close()
	defer secure.Close()
	http.DefaultTransport.(*http.Transport).TLSClientConfig = secure.Client().Transport.(*http.Transport).TLSClientConfig
	defer func() { http.DefaultTransport.(*http.Transport).TLSClientConfig = nil }()
	to := func(link string) string { return "/?to=" + url.QueryEscape(link) }
	for _, x := range []struct {
		link, checksum string
		ok             bool
	}{
		{secure.URL, "", true}, {secure.URL, right, true}, {secure.URL, "00", false},
		{plain.URL, "", false}, {plain.URL, right, true}, {"file:///etc/passwd", right, false}, {"backup.tar.gz", right, false},
		{secure.URL + to(secure.URL), "", true}, {secure.URL + to(plain.URL), right, false}, {plain.URL + to(secure.URL), right, true},
		{plain.URL + to("file:///etc/passwd"), right, false},
	} {
		if got, err := fetch(x.link, x.checksum); (err == nil) != x.ok || x.ok && !bytes.Equal(got, data) {
			t.Errorf("%s %s: %q %v", x.link, x.checksum, got, err)
		}
	}
}

func TestHealth(t *testing.T) {
	c, _ := sandbox(t)
	if err := Health(c.Helper, 1); err == nil {
		t.Error("healthy before it started")
	}
	if _, err := c.prepare(); err != nil {
		t.Fatal(err)
	}
	answer := http.StatusOK
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(answer) }))
	pair, err := tls.LoadX509KeyPair(c.state("tls/cert.pem"), c.state("tls/key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	web.TLS = &tls.Config{Certificates: []tls.Certificate{pair}} //nolint:gosec // a test
	web.StartTLS()
	defer web.Close()
	at, _ := url.Parse(web.URL)
	port, _ := strconv.Atoi(at.Port())
	if err := Health(c.Helper, port); err != nil {
		t.Error(err)
	}
	answer = http.StatusInternalServerError
	if Health(c.Helper, port) == nil {
		t.Error("an error passes")
	}
	answer = http.StatusOK
	if err := errors.Join(os.Remove(c.state("tls/cert.pem")), c.certificate()); err != nil {
		t.Fatal(err)
	}
	if Health(c.Helper, port) == nil {
		t.Error("another certificate passes")
	}
}

func TestJobs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(context.Background())
		began, runs, ended := time.Now(), []time.Duration{}, make(chan struct{})
		j := job{"test", 20 * time.Second, time.Minute, 5 * time.Second, func() error {
			runs = append(runs, time.Since(began))
			time.Sleep(10 * time.Second)
			return nil
		}}
		go func() { j.every(ctx); close(ended) }()
		time.Sleep(95 * time.Second) // in the second run
		stop()
		<-ended
		if took := time.Since(began); took != 100*time.Second || !slices.Equal(runs, []time.Duration{20 * time.Second, 90 * time.Second}) {
			t.Error(took, runs)
		}
	})

	failed, said := 0, []int{}
	for i := 1; i <= 200; i++ {
		if report("test", errors.New("no"), &failed) != "" {
			said = append(said, i)
		}
	}
	if !slices.Equal(said, []int{1, 3, 10, 100, 200}) {
		t.Error(said)
	}
	if line := report("test", nil, &failed); line != "job test works again after 200 failed runs in a row" || report("test", nil, &failed) != "" {
		t.Error(line)
	}
}

// A server that had internal names and a certificate of Let's Encrypt, from versions up to 4.3, starts as any other.
func TestCertificateOfAnotherIssuer(t *testing.T) {
	c, _ := sandbox(t)
	issue := func(until time.Time) string {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		issuer := &x509.Certificate{Subject: pkix.Name{CommonName: "Let's Encrypt"}}
		made := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "*.lab.example"}, NotAfter: until}
		der, err := x509.CreateCertificate(rand.Reader, made, issuer, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	for name, text := range map[string]string{
		"dns-zone.json":     `{"enabled":true,"zone":"lab.example","records":[{"domain":"nas.lab.example","answer":"10.8.0.3","kind":"A"}]}`,
		"cert-renew.json":   `{"ok":true}`,
		"acme/account.json": "{}",
		"tls/cert.pem":      issue(time.Now().Add(time.Hour)),
		"tls/key.pem":       "its key",
	} {
		write(t, c.state(name), text)
	}
	write(t, filepath.Join(c.Etc, "cloudflare.token"), "CLOUDFLARE_DNS_API_TOKEN=x")
	if _, err := c.prepare(); err != nil || readText(c.state("tls/key.pem")) != "its key" {
		t.Error("a certificate that is still good is replaced", err)
	}
	write(t, c.state("tls/cert.pem"), issue(time.Now().Add(-time.Hour)))
	if err := c.certificate(); err != nil {
		t.Fatal(err)
	}
	_, err := tls.LoadX509KeyPair(c.state("tls/cert.pem"), c.state("tls/key.pem"))
	mine := readText(c.state("tls/cert.pem"))
	if cert, _ := certificate(c.Helper); err != nil || cert.Subject.CommonName != hostName() {
		t.Error("no certificate of its own after the other one ran out", err)
	}
	if err := c.certificate(); err != nil || readText(c.state("tls/cert.pem")) != mine {
		t.Error("its own certificate is not kept", err)
	}
}
