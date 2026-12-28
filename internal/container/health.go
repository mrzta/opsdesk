package container

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/root"
)

// Health is nil when the web interface answers with the certificate that is on disk. That one is trusted and no other,
// so another process on the address does not pass.
func Health(h *root.Helper, port int) error {
	bind, err := bound(h)
	if err != nil {
		return err
	}
	cert, err := certificate(h)
	if err != nil {
		return err
	}
	name := bind[0]
	if len(cert.DNSNames) > 0 {
		name = strings.Replace(cert.DNSNames[0], "*", "health", 1)
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(cert)
	client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: trusted, ServerName: name,
		Time: func() time.Time { return cert.NotBefore.Add(time.Second) }, // it may be past its date
	}}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
		"https://"+net.JoinHostPort(bind[0], strconv.Itoa(port))+"/api/health", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("the web interface answers %s", resp.Status)
	}
	return nil
}

func certificate(h *root.Helper) (*x509.Certificate, error) {
	path := filepath.Join(h.State, "tls", "cert.pem")
	block, _ := pem.Decode([]byte(readText(path)))
	if block == nil {
		return nil, fmt.Errorf("no certificate in %s", path)
	}
	return x509.ParseCertificate(block.Bytes)
}
