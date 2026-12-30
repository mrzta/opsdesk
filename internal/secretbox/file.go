package secretbox

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"

	"golang.org/x/crypto/argon2"
)

// A file that leaves this server is locked with a password that only the person has. master.key stays here, and could not open it elsewhere:
//
//	fileHead || 16-byte salt || 12-byte nonce || AES-256-GCM ciphertext and tag
//
// The key is Argon2id of the password, and all before the ciphertext is authenticated with it. Another way to make the key gets another fileHead.
const (
	fileHead = "OpsDesk VPN locked file 1\n"
	saltLen  = 16
	nonceLen = 12

	// FileMore is how much longer the locked file is.
	FileMore = len(fileHead) + saltLen + nonceLen + 16
)

// ErrPassword is another password, or a file that was changed: nobody can tell which.
var ErrPassword = errors.New("the password is wrong, or the file is damaged")

// IsLocked is whether LockFile made it.
func IsLocked(data []byte) bool { return bytes.HasPrefix(data, []byte(fileHead)) }

func fileBox(password string, salt []byte) cipher.AEAD {
	block, err := aes.NewCipher(argon2.IDKey([]byte(password), salt, 3, 64<<10, 2, KeyLen))
	if err != nil {
		panic(err) // the length is right
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return gcm
}

// LockFile encrypts it.
func LockFile(data []byte, password string) []byte {
	out := make([]byte, len(fileHead)+saltLen+nonceLen, len(fileHead)+saltLen+nonceLen+len(data)+16)
	copy(out, fileHead)
	_, _ = rand.Read(out[len(fileHead):])
	salt, nonce := out[len(fileHead):len(fileHead)+saltLen], out[len(fileHead)+saltLen:]
	return fileBox(password, salt).Seal(out, nonce, data, bytes.Clone(out))
}

// OpenFile decrypts it.
func OpenFile(data []byte, password string) ([]byte, error) {
	head := len(fileHead) + saltLen + nonceLen
	if !IsLocked(data) || len(data) < head {
		return nil, ErrPassword
	}
	plain, err := fileBox(password, data[len(fileHead):len(fileHead)+saltLen]).Open(nil, data[head-nonceLen:head], data[head:], data[:head])
	if err != nil {
		return nil, ErrPassword
	}
	return plain, nil
}
