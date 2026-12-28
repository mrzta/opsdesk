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

// NewSNITLSConfig loads the default TLS certificate/key from certFile/keyFile
// (reloading automatically when renewed on disk) and serves per-domain certs
// from zonesDir (<zone>.crt / <zone>.key) via SNI, matching gunicorn.conf.py.
func NewSNITLSConfig(certFile, keyFile, zonesDir string) (*tls.Config, error) {
	initial, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	var initialStamp int64
	if st, err := os.Stat(certFile); err == nil {
		initialStamp = st.ModTime().UnixNano()
	}

	var (
		mu          sync.Mutex
		defaultCert = cachedCert{modTime: initialStamp, cert: &initial}
		zoneCache   = map[string]cachedCert{}
	)

	getDefault := func() *tls.Certificate {
		st, err := os.Stat(certFile)
		if err != nil || st.IsDir() {
			mu.Lock()
			c := defaultCert.cert
			mu.Unlock()
			return c
		}
		stamp := st.ModTime().UnixNano()
		mu.Lock()
		if stamp == defaultCert.modTime {
			c := defaultCert.cert
			mu.Unlock()
			return c
		}
		mu.Unlock()
		if pair, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
			mu.Lock()
			defaultCert = cachedCert{modTime: stamp, cert: &pair}
			mu.Unlock()
			return &pair
		}
		mu.Lock()
		c := defaultCert.cert
		mu.Unlock()
		return c
	}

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
			if c, ok := zoneCache[zone]; ok && c.modTime == stamp {
				mu.Unlock()
				return c.cert
			}
			mu.Unlock()
			pair, err := tls.LoadX509KeyPair(crt, filepath.Join(zonesDir, zone+".key"))
			if err != nil {
				continue
			}
			mu.Lock()
			zoneCache[zone] = cachedCert{modTime: stamp, cert: &pair}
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
			return getDefault(), nil
		},
	}, nil
}
