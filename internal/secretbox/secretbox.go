// Package secretbox encrypts the saved credentials with master.key, which is in no backup:
//
//	enc:v1:<base64(12-byte nonce || AES-256-GCM ciphertext and tag)>
//
// Each is sealed for one purpose, so that it cannot be used in place of another.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	Prefix = "enc:v1:"
	KeyLen = 32

	// LentKey is a copy of the Docker secret, which "opsdesk start" makes when that is the key.
	LentKey = "/run/opsdesk-master.key"
)

var mu sync.Mutex // so that a new key is made once

// IsSealed is whether a saved value is encrypted already.
func IsSealed(value string) bool { return strings.HasPrefix(value, Prefix) }

// createKey never replaces a key, and nobody ever sees half of one.
func createKey(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // the key itself is private
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".master.key-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	key := make([]byte, KeyLen)
	_, _ = rand.Read(key)
	_, err = tmp.Write(key)
	if err := errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), path); !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil // somebody else was first
}

// box opens the master key: the Docker secret's, or else the one in the state folder.
func box(stateDir string, create bool) (cipher.AEAD, error) {
	mu.Lock()
	defer mu.Unlock()
	path := LentKey
	if _, err := os.Stat(path); err != nil {
		path = filepath.Join(stateDir, "master.key")
	}
	key, err := os.ReadFile(path)
	if create && errors.Is(err, os.ErrNotExist) {
		if err = createKey(path); err == nil {
			key, err = os.ReadFile(path)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read the key file %s: %w", path, err)
	}
	if len(key) != KeyLen {
		return nil, fmt.Errorf("the key file %s is damaged", path)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts a value. An empty or sealed one stays as it is.
func Seal(value, purpose, stateDir string) (string, error) {
	if value == "" || IsSealed(value) {
		return value, nil
	}
	gcm, err := box(stateDir, true)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	return Prefix + base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(value), []byte(purpose))), nil
}

// Unseal decrypts a value. One that is not sealed stays as it is.
func Unseal(value, purpose, stateDir string) (string, error) {
	if !IsSealed(value) {
		return value, nil
	}
	gcm, err := box(stateDir, false)
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(value[len(Prefix):])
	if err == nil && len(raw) > gcm.NonceSize() {
		var plain []byte
		if plain, err = gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(purpose)); err == nil {
			return string(plain), nil
		}
	}
	return "", fmt.Errorf("a saved credential (%s) cannot be decrypted; enter it again", purpose)
}

// UnsealOrBlank is Unseal, with "" for a value that cannot be read.
func UnsealOrBlank(value, purpose, stateDir string) string {
	plain, _ := Unseal(value, purpose, stateDir)
	return plain
}
