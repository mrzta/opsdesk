package container

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/secretbox"
)

// masterKey finds or makes the key that encrypts saved credentials. It can live outside the state volume, as a Docker
// secret (compose.secrets.yaml). One that is in the volume wins, so a server never loses what it saved.
func (c *container) masterKey() error {
	own, lent := c.state("master.key"), filepath.Join(c.Run, filepath.Base(secretbox.LentKey))
	_ = os.Remove(lent)
	secret, err := os.ReadFile(filepath.Join(c.Run, "secrets", "opsdesk_master_key"))
	given := err == nil && len(secret) > 0
	if given && exists(own) {
		fmt.Fprintf(os.Stderr, "note: %s exists, so the opsdesk_master_key secret is not used (saved credentials are sealed with that key).\n", own)
	} else if given && len(secret) == secretbox.KeyLen {
		return errors.Join(os.WriteFile(lent, secret, 0o600), chown(lent, webID, webID))
	} else if given {
		warn("the opsdesk_master_key secret is not %d bytes; ignored", secretbox.KeyLen)
	}
	if exists(own) {
		return nil
	}
	return keep(own, random(secretbox.KeyLen), 0o600)
}

// keep writes a file of the web interface: all of it or nothing, also when the disk is full or the power goes. Never through a link: the folder is the web
// interface's.
func keep(path string, data []byte, mode fs.FileMode) error {
	tmp := path + ".new"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) // there is none when all went well
	_, err = f.Write(data)
	if err := errors.Join(err, f.Sync(), f.Close(), chown(tmp, webID, webID)); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // it never fails
	return b
}

// certificate makes the one for HTTPS, signed by itself, for this server's name and addresses. The apps know that one,
// so it stays. One of Let's Encrypt, which versions up to 4.3 could get, stays until it runs out.
func (c *container) certificate() error {
	path := c.state("tls/cert.pem")
	old, err := certificate(c.Helper)
	if exists(path) && (err != nil || bytes.Equal(old.RawIssuer, old.RawSubject) || time.Now().Before(old.NotAfter)) {
		return nil
	}
	name, now := hostName(), time.Now()
	made := &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: now, NotAfter: now.AddDate(0, 0, 7300),
		// Only for this server itself. It is no authority: whoever tells a PC to trust it does not let this server vouch for other websites.
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, a := range c.addresses {
		if ip := net.ParseIP(a); ip != nil {
			made.IPAddresses = append(made.IPAddresses, ip)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	cert, err := x509.CreateCertificate(rand.Reader, made, made, key.Public(), key)
	if err != nil {
		return err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := keep(c.state("tls/key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0o600); err != nil {
		return err
	}
	return keep(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0o644)
}

// setupLink prints the link that makes the admin account, while there is none.
func (c *container) setupLink(addresses []string) error {
	if exists(c.state("admin.json")) || c.cfg.Auth == "none" {
		return nil
	}
	path := c.state("setup-token")
	token := strings.TrimSpace(readText(path))
	if token == "" {
		token = hex.EncodeToString(random(24))
		if err := keep(path, []byte(token+"\n"), 0o600); err != nil {
			return err
		}
	}
	fmt.Println("Create your admin account (this link works once):")
	for _, a := range addresses {
		fmt.Printf("  https://%s/setup?token=%s\n", net.JoinHostPort(a, strconv.Itoa(c.cfg.AppPort)), token)
	}
	return nil
}
