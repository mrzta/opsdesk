package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func makeCert(t *testing.T, cn string, dns []string, ips []net.IP, notBefore, notAfter time.Time, serial int64) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		DNSNames:              dns,
		IPAddresses:           ips,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair, certPEM
}

func startTLSHealth(t *testing.T, mainCert tls.Certificate, zoneCert *tls.Certificate) (string, int) {
	t.Helper()
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if zoneCert != nil && hello.ServerName != "" {
				return zoneCert, nil
			}
			return &mainCert, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

func setupState(t *testing.T, certPEM []byte, host string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	tlsDir := filepath.Join(dir, "tls")
	if err := os.MkdirAll(tlsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tlsDir, "cert.pem"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	bind := filepath.Join(dir, "opsdesk.bind")
	if err := os.WriteFile(bind, []byte(host+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, bind
}

func TestHealthcheckTLSVariants(t *testing.T) {
	now := time.Now()
	valid := func() (time.Time, time.Time) { return now.Add(-time.Hour), now.Add(time.Hour) }
	nb, na := valid()
	zoneCert, _ := makeCert(t, "zone.example", []string{"*.zone.example"}, nil, nb, na, 99)

	cases := []struct {
		name     string
		cn       string
		dns      []string
		ips      []net.IP
		nb, na   time.Time
		withZone bool
		wantErr  bool
		swapCert bool
	}{
		{"dns and ip SAN", "vpn.local", []string{"vpn.local"}, []net.IP{net.ParseIP("127.0.0.1")}, nb, na, false, false, false},
		// Without InsecureSkipVerify (CodeQL go/disabled-certificate-check), Go's crypto/tls
		// requires an IP SAN matching the dialed IP literal.
		{"cn only refused without IP SAN", "my-server", nil, nil, nb, na, false, true, false},
		{"wildcard dns refused without IP SAN", "*.example.com", []string{"*.example.com"}, nil, nb, na, false, true, false},
		{"expired pinned cert with IP SAN", "vpn.local", []string{"vpn.local"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-48 * time.Hour), now.Add(-24 * time.Hour), false, false, false},
		{"server with zone cert keeps main cert on IP", "vpn.local", []string{"vpn.local"}, []net.IP{net.ParseIP("127.0.0.1")}, nb, na, true, false, false},
		{"different cert refused", "vpn.local", []string{"vpn.local"}, []net.IP{net.ParseIP("127.0.0.1")}, nb, na, false, true, true},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert, pemBytes := makeCert(t, tc.cn, tc.dns, tc.ips, tc.nb, tc.na, int64(i+1))
			diskPEM := pemBytes
			if tc.swapCert {
				_, diskPEM = makeCert(t, "other", nil, nil, nb, na, int64(100+i))
			}
			var zc *tls.Certificate
			if tc.withZone {
				zc = &zoneCert
			}
			host, port := startTLSHealth(t, cert, zc)
			state, bind := setupState(t, diskPEM, host)
			err := runWithBind(state, port, bind)
			if (err != nil) != tc.wantErr {
				t.Fatalf("runWithBind err=%v wantErr=%v", err, tc.wantErr)
			}
		})
	}
}
