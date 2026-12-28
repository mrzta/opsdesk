package server

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type cachedCert struct {
	modTime int64
	cert    *tls.Certificate
	leaf    *x509.Certificate
}

func loadCachedCert(certFile, keyFile string) (cachedCert, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return cachedCert{}, err
	}
	var stamp int64
	if st, err := os.Stat(certFile); err == nil {
		stamp = st.ModTime().UnixNano()
	}
	var leaf *x509.Certificate
	if len(pair.Certificate) > 0 {
		leaf, _ = x509.ParseCertificate(pair.Certificate[0])
	}
	return cachedCert{modTime: stamp, cert: &pair, leaf: leaf}, nil
}

func certMatchesName(leaf *x509.Certificate, name string) bool {
	if leaf == nil || name == "" {
		return false
	}
	return leaf.VerifyHostname(name) == nil
}

// NewSNITLSConfig loads the default TLS certificate/key from certFile/keyFile
// (reloading automatically when renewed on disk) and serves per-domain certs
// from zonesDir (<zone>.crt / <zone>.key) via SNI, matching gunicorn.conf.py.
// The main certificate always wins for its own DNS names, even if a zone shares the name.
func NewSNITLSConfig(certFile, keyFile, zonesDir string) (*tls.Config, error) {
	initial, err := loadCachedCert(certFile, keyFile)
	if err != nil {
		return nil, err
	}

	var (
		mu          sync.Mutex
		defaultCert = initial
		zoneCache   = map[string]cachedCert{}
	)

	getDefault := func() cachedCert {
		st, err := os.Stat(certFile)
		if err != nil || st.IsDir() {
			mu.Lock()
			c := defaultCert
			mu.Unlock()
			return c
		}
		stamp := st.ModTime().UnixNano()
		mu.Lock()
		if stamp == defaultCert.modTime {
			c := defaultCert
			mu.Unlock()
			return c
		}
		mu.Unlock()
		if loaded, err := loadCachedCert(certFile, keyFile); err == nil {
			mu.Lock()
			defaultCert = loaded
			mu.Unlock()
			return loaded
		}
		mu.Lock()
		c := defaultCert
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
			def := getDefault()
			// Always serve the main certificate for its own DNS names, even if a zone shares the name.
			if hello.ServerName == "" || certMatchesName(def.leaf, hello.ServerName) {
				return def.cert, nil
			}
			if found := lookupZone(hello.ServerName); found != nil {
				return found, nil
			}
			return def.cert, nil
		},
	}, nil
}
