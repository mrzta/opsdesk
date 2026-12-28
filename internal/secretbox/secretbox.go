// Package secretbox implements encryption at rest for saved credentials,
// byte-for-byte compatible with opsdesk/secretbox.py:
//
//	enc:v1:<base64(12-byte nonce || AES-256-GCM ciphertext+tag)>
//
// The purpose string is authenticated as AAD so a sealed value copied to a
// different field will fail to decrypt.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	Prefix      = "enc:v1:"
	SystemState = "/var/lib/opsdesk-vpn"
	SystemKey   = "/etc/opsdesk-vpn/master.key"
	KeyEnv      = "OPSDESK_VPN_KEY_FILE"
	keyLen      = 32
	nonceLen    = 12
)

// ErrSecret indicates a missing/invalid master key or failed decryption.
type ErrSecret struct {
	Message string
}

func (e *ErrSecret) Error() string { return e.Message }

var mu sync.Mutex

// KeyPath resolves the master key location matching opsdesk/secretbox.py:key_path.
func KeyPath(stateDir string) string {
	if override := os.Getenv(KeyEnv); override != "" {
		return override
	}
	if stateDir == "" {
		stateDir = SystemState
	}
	if abs, err := filepath.Abs(stateDir); err == nil && abs == SystemState {
		return SystemKey
	}
	return filepath.Join(stateDir, "master.key")
}

// IsSealed reports whether value already carries the enc:v1: prefix.
func IsSealed(value string) bool {
	return strings.HasPrefix(value, Prefix)
}

func readKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, &ErrSecret{Message: fmt.Sprintf("cannot read the key file %s: %v", path, err)}
	}
	if len(data) != keyLen {
		return nil, &ErrSecret{Message: fmt.Sprintf("the key file %s is damaged", path)}
	}
	return data, nil
}

func createKey(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".master.key-"+hex.EncodeToString(suffix))
	key := make([]byte, keyLen)
	if _, err := rand.Read(key); err != nil {
		return err
	}

	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(key); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		// Some filesystems / Windows sandboxes deny hardlinks; fall back to O_EXCL create
		// so an existing key is never overwritten.
		dest, exclErr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if exclErr != nil {
			if errors.Is(exclErr, os.ErrExist) {
				return nil
			}
			return err
		}
		_, wErr := dest.Write(key)
		sErr := dest.Sync()
		cErr := dest.Close()
		if wErr != nil {
			return wErr
		}
		if sErr != nil {
			return sErr
		}
		return cErr
	}
	return nil
}

func loadKey(path string, create bool) ([]byte, error) {
	mu.Lock()
	defer mu.Unlock()
	key, err := readKey(path)
	if err != nil {
		return nil, err
	}
	if key == nil && create {
		if err := createKey(path); err != nil {
			return nil, &ErrSecret{Message: fmt.Sprintf("cannot create key file %s: %v", path, err)}
		}
		key, err = readKey(path)
		if err != nil {
			return nil, err
		}
	}
	if key == nil {
		return nil, &ErrSecret{Message: fmt.Sprintf("the key file %s is missing", path)}
	}
	return key, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts value with AES-256-GCM authenticated by purpose.
// Empty and already sealed values are returned unchanged.
func Seal(value, purpose, stateDir string) (string, error) {
	if value == "" || IsSealed(value) {
		return value, nil
	}
	key, err := loadKey(KeyPath(stateDir), true)
	if err != nil {
		return "", err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, []byte(value), []byte(purpose))
	return Prefix + base64.StdEncoding.EncodeToString(ct), nil
}

// Unseal decrypts a sealed value. Unsealed values are returned unchanged.
func Unseal(value, purpose, stateDir string) (string, error) {
	if !IsSealed(value) {
		return value, nil
	}
	key, err := loadKey(KeyPath(stateDir), false)
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(value[len(Prefix):])
	if err != nil || len(raw) < nonceLen+16 {
		return "", &ErrSecret{Message: fmt.Sprintf("a saved credential (%s) cannot be decrypted; enter it again", purpose)}
	}
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	plain, err := gcm.Open(nil, raw[:nonceLen], raw[nonceLen:], []byte(purpose))
	if err != nil {
		return "", &ErrSecret{Message: fmt.Sprintf("a saved credential (%s) cannot be decrypted; enter it again", purpose)}
	}
	return string(plain), nil
}

// UnsealOrBlank returns "" if decryption fails.
func UnsealOrBlank(value, purpose, stateDir string) string {
	plain, err := Unseal(value, purpose, stateDir)
	if err != nil {
		return ""
	}
	return plain
}
