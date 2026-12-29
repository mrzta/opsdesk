// Package auth is how somebody gets in: the one admin account with its second factor and passkeys, the signed-in
// browsers, and the limits on trying.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 says so
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

// TOTPStep is how many seconds a code of the authenticator app lasts.
const TOTPStep = 30

var (
	b32       = base32.StdEncoding.WithPadding(base32.NoPadding)
	b64       = base64.RawStdEncoding
	sixDigits = regexp.MustCompile(`^[0-9]{6}$`)
	gaps      = regexp.MustCompile(`[\s-]+`)
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // it never fails
	return b
}

// NewToken is 256 random bits for an address, a header or a cookie.
func NewToken() string { return base64.RawURLEncoding.EncodeToString(randomBytes(32)) }

// Hash is what is saved of a token, so that a stolen file lets nobody in.
func Hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Same compares two secrets without telling by the time it takes where they differ. Nothing is never the same.
func Same(a, b string) bool { return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func hashPassword(password string) string {
	const seconds, memory, threads = 3, 64 * 1024, 4
	salt := randomBytes(16)
	sum := argon2.IDKey([]byte(password), salt, seconds, memory, threads, 32)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, memory, seconds, threads, b64.EncodeToString(salt), b64.EncodeToString(sum))
}

func rightPassword(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return false
	}
	var memory, seconds uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &seconds, &threads); err != nil || seconds == 0 || threads == 0 {
		return false
	}
	salt, err := b64.DecodeString(parts[4])
	want, bad := b64.DecodeString(parts[5])
	if err != nil || bad != nil || len(want) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare(argon2.IDKey([]byte(password), salt, seconds, memory, threads, uint32(len(want))), want) == 1 //nolint:gosec // 32
}

// TOTPUri is the address in the QR code for an authenticator app.
func TOTPUri(secret, account, issuer string) string {
	issuer = url.PathEscape(issuer)
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=%d", issuer, url.PathEscape(account), secret, issuer, TOTPStep)
}

// TOTPCode is the code for one step of thirty seconds.
func TOTPCode(secret string, step int64) (string, error) {
	key, err := b32.DecodeString(secret)
	if err != nil || len(key) == 0 { // anybody knows the codes of an empty one
		return "", errors.New("the secret for two-factor codes is not readable")
	}
	mac := hmac.New(sha1.New, key)
	_ = binary.Write(mac, binary.BigEndian, step)
	sum := mac.Sum(nil)
	at := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[at:at+4])&0x7fffffff)%1_000_000), nil
}

// matchTOTP is the step a code belongs to: now, or the one before or after for a clock that is a little off. A step
// up to `after` was used before.
func matchTOTP(secret, code string, after int64) (step int64, ok bool) {
	now := time.Now().Unix() / TOTPStep
	for s := now - 1; s <= now+1; s++ {
		if want, err := TOTPCode(secret, s); err == nil && Same(want, code) && s > after {
			step, ok = s, true
		}
	}
	return step, ok
}
