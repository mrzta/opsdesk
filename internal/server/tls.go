package server

import (
	"crypto/tls"
	"fmt"
	"os"
	"sync"
	"time"
)

// NewTLSConfig answers with this certificate, and reads it again when its file is a new one.
func NewTLSConfig(certFile, keyFile string) (*tls.Config, error) {
	var mu sync.Mutex
	var known *tls.Certificate
	var made time.Time
	newest := func() (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		st, err := os.Stat(certFile)
		if err != nil || st.ModTime().Equal(made) {
			return known, err
		}
		pair, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err == nil {
			known, made = &pair, st.ModTime()
		}
		return known, err
	}
	if _, err := newest(); err != nil {
		return nil, fmt.Errorf("failed to load TLS certificate: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		last, _ := newest() // or the one before, while the new one cannot be read
		return last, nil
	}}, nil
}
