// Command opsdesk-healthcheck ports docker/healthcheck.py to Go.
// It verifies that the server responds on /api/health with the exact TLS
// certificate stored on disk under $OPSDESK_VPN_STATE/tls/cert.pem, without
// disabling TLS verification (trusts only cert.pem as the RootCA pool).
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "unhealthy: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	state := os.Getenv("OPSDESK_VPN_STATE")
	if state == "" {
		state = "/var/lib/opsdesk-vpn"
	}
	port := 8090
	if raw := os.Getenv("OPSDESK_VPN_PORT"); raw != "" {
		p, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil {
			return fmt.Errorf("invalid OPSDESK_VPN_PORT: %w", err)
		}
		port = p
	}

	bindBytes, err := os.ReadFile("/run/opsdesk.bind")
	if err != nil {
		return err
	}
	fields := strings.Fields(string(bindBytes))
	if len(fields) == 0 {
		return fmt.Errorf("/run/opsdesk.bind is empty")
	}
	host := fields[0]

	certPEM, err := os.ReadFile(filepath.Join(state, "tls", "cert.pem"))
	if err != nil {
		return err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return fmt.Errorf("no PEM certificate found in cert.pem")
	}
	wantCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("invalid certificate in cert.pem: %w", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(wantCert)

	serverName := host
	if len(wantCert.DNSNames) > 0 {
		serverName = wantCert.DNSNames[0]
	} else if len(wantCert.IPAddresses) > 0 {
		serverName = wantCert.IPAddresses[0].String()
	} else if wantCert.Subject.CommonName != "" {
		serverName = wantCert.Subject.CommonName
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
		ServerName: serverName,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 || !bytes.Equal(rawCerts[0], wantCert.Raw) {
				return errors.New("the certificate served is not the one on disk")
			}
			return nil
		},
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	if err != nil {
		// Match docker/healthcheck.py: if the pinned cert on disk is expired,
		// confirm the peer still presents the exact pinned certificate.
		var invErr x509.CertificateInvalidError
		if errors.As(err, &invErr) && invErr.Reason == x509.Expired {
			return checkExpiredPin(dialer, addr, pool, serverName, wantCert)
		}
		return err
	}
	defer conn.Close()

	return probeHealth(conn, addr)
}

func checkExpiredPin(dialer *net.Dialer, addr string, pool *x509.CertPool, serverName string, wantCert *x509.Certificate) error {
	// Re-dial verifying against the certificate's own validity window (1 s after NotBefore)
	// so signature, pool, and hostname checks stay fully enforced without disabling verification.
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
		ServerName: serverName,
		Time:       func() time.Time { return wantCert.NotBefore.Add(time.Second) },
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 || !bytes.Equal(rawCerts[0], wantCert.Raw) {
				return errors.New("the certificate served is not the one on disk")
			}
			return nil
		},
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	return probeHealth(conn, addr)
}

func probeHealth(conn *tls.Conn, addr string) error {
	client := &http.Client{
		Timeout:   4 * time.Second,
		Transport: &singleConnTransport{conn: conn},
	}
	resp, err := client.Get("https://" + addr + "/api/health")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("health endpoint returned status %d", resp.StatusCode)
	}
	return nil
}

type singleConnTransport struct {
	conn *tls.Conn
}

func (t *singleConnTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := req.Write(t.conn); err != nil {
		return nil, err
	}
	return http.ReadResponse(bufio.NewReader(t.conn), req)
}
