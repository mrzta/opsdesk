package server

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type cachedCert struct {
	modTime int64
	cert    *tls.Certificate
}

// NewSNITLSConfig loads the default TLS certificate and key from certFile/keyFile
// and serves per-domain certificates from zonesDir (<zone>.crt / <zone>.key) via SNI,
// matching gunicorn.conf.py.
func NewSNITLSConfig(certFile, keyFile, zonesDir string) (*tls.Config, error) {
	defaultCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	var (
		mu    sync.Mutex
		cache = map[string]cachedCert{}
	)
	lookupZone := func(name string) *tls.Certificate {
		if zonesDir == "" || name == "" {
			return nil
		}
		name = strings.ToLower(strings.TrimSpace(name))
		_, parent, _ := strings.Cut(name, ".")
		for _, zone := range []string{name, parent} {
			if zone == "" || strings.ContainsAny(zone, `/\`) {
				continue
			}
			crt := filepath.Join(zonesDir, zone+".crt")
			st, err := os.Stat(crt)
			if err != nil || st.IsDir() {
				continue
			}
			stamp := st.ModTime().UnixNano()
			mu.Lock()
			if c, ok := cache[zone]; ok && c.modTime == stamp {
				mu.Unlock()
				return c.cert
			}
			mu.Unlock()
			pair, err := tls.LoadX509KeyPair(crt, filepath.Join(zonesDir, zone+".key"))
			if err != nil {
				continue
			}
			mu.Lock()
			cache[zone] = cachedCert{modTime: stamp, cert: &pair}
			mu.Unlock()
			return &pair
		}
		return nil
	}

	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if found := lookupZone(hello.ServerName); found != nil {
				return found, nil
			}
			return &defaultCert, nil
		},
		SessionTicketsDisabled: false,
	}, nil
}
