// Command opsdesk-healthcheck ports docker/healthcheck.py to Go.
// It verifies that the server responds on /api/health with the exact TLS
// certificate stored on disk under $OPSDESK_VPN_STATE/tls/cert.pem.
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/pem"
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
	wantDER := block.Bytes

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true, // Verified against exact DER pin below.
	})
	if err != nil {
		return err
	}
	defer conn.Close()

	peers := conn.ConnectionState().PeerCertificates
	if len(peers) == 0 || !bytes.Equal(peers[0].Raw, wantDER) {
		return fmt.Errorf("the certificate served is not the one on disk")
	}

	// Reuse the already-verified pinned TLS connection for the single GET.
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
