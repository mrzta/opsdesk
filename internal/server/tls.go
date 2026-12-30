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
	// Phones with Android 8 and 9 have no TLS 1.3. Of 1.2 only what has a new key for every connection and nothing that was ever broken.
	strong := []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: strong, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		last, _ := newest() // or the one before, while the new one cannot be read
		return last, nil
	}}, nil
}
