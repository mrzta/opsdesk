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

const defaultBindPath = "/run/opsdesk.bind"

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
	return runWithBind(state, port, defaultBindPath)
}

func runWithBind(state string, port int, bindPath string) error {
	bindBytes, err := os.ReadFile(bindPath)
	if err != nil {
		return err
	}
	fields := strings.Fields(string(bindBytes))
	if len(fields) == 0 {
		return fmt.Errorf("%s is empty", bindPath)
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

	// Dial the raw IP address, and pick a verification name from the certificate
	// (replacing a wildcard "*." with "check."). When the server checks its main
	// certificate's own names before zonesDir, this verifies DNS-only and wildcard
	// certificates without InsecureSkipVerify and without picking a zone cert.
	serverName := host
	if len(wantCert.IPAddresses) > 0 {
		for _, ip := range wantCert.IPAddresses {
			if ip.String() == host {
				serverName = host
				break
			}
		}
		if serverName == host && len(wantCert.DNSNames) > 0 {
			// Check if host wasn't in IPAddresses; use first DNS name below.
			foundIP := false
			for _, ip := range wantCert.IPAddresses {
				if ip.String() == host {
					foundIP = true
					break
				}
			}
			if !foundIP {
				serverName = pickDNSName(wantCert.DNSNames[0])
			}
		}
	} else if len(wantCert.DNSNames) > 0 {
		serverName = pickDNSName(wantCert.DNSNames[0])
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	conn, err := dialPinned(dialer, addr, pool, serverName, wantCert, time.Now)
	if err != nil {
		return err
	}
	defer conn.Close()
	return probeHealth(conn, addr)
}

func pickDNSName(name string) string {
	if strings.HasPrefix(name, "*.") {
		return "check." + strings.TrimPrefix(name, "*.")
	}
	return name
}

func dialPinned(dialer *net.Dialer, addr string, pool *x509.CertPool, serverName string, wantCert *x509.Certificate, nowFn func() time.Time) (*tls.Conn, error) {
	verify := func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 || !bytes.Equal(rawCerts[0], wantCert.Raw) {
			return errors.New("the certificate served is not the one on disk")
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return err
		}
		// Match docker/healthcheck.py: accept any name when the exact pinned DER matches;
		// still verify chain signature against the single-cert RootCA pool.
		opts := x509.VerifyOptions{
			Roots:       pool,
			CurrentTime: nowFn(),
		}
		if _, err := leaf.Verify(opts); err != nil {
			var invErr x509.CertificateInvalidError
			if errors.As(err, &invErr) && invErr.Reason == x509.Expired {
				// Re-verify inside the certificate's own validity window so signature
				// verification stays enforced even when the pinned cert has expired.
				opts.CurrentTime = wantCert.NotBefore.Add(time.Second)
				_, err = leaf.Verify(opts)
			}
			if err != nil {
				return err
			}
		}
		return nil
	}

	now := nowFn()
	tlsTime := nowFn
	if now.After(wantCert.NotAfter) || now.Before(wantCert.NotBefore) {
		// Match docker/healthcheck.py: if the pinned cert on disk is expired,
		// verify signature and chain inside its validity window without disabling verification.
		pinnedTime := wantCert.NotBefore.Add(time.Second)
		tlsTime = func() time.Time { return pinnedTime }
	}
	tlsCfg := &tls.Config{
		MinVersion:            tls.VersionTLS12,
		RootCAs:               pool,
		ServerName:            serverName,
		Time:                  tlsTime,
		VerifyPeerCertificate: verify,
		VerifyConnection: func(cs tls.ConnectionState) error {
			raws := make([][]byte, len(cs.PeerCertificates))
			for i, c := range cs.PeerCertificates {
				raws[i] = c.Raw
			}
			return verify(raws, nil)
		},
	}
	return tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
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
