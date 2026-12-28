// Package auth ports the login rate limiter, TOTP (RFC 6238), and CSRF
// helpers from opsdesk/services/auth.py using only the Go standard library.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP specifies HMAC-SHA1.
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	MaxLock      = 6 * 3600
	StrikeMemory = 24 * 3600
	TOTPStep     = 30
)

type lockEntry struct {
	until   float64
	strikes int
}

// RateLimiter locks out a key after maxFails failures within window seconds,
// doubling the lockout duration on each repeat strike up to MaxLock.
type RateLimiter struct {
	Now      func() time.Time
	MaxFails int
	Window   float64

	mu     sync.Mutex
	fails  map[string][]float64
	locked map[string]lockEntry
}

// NewRateLimiter constructs a RateLimiter with the Python defaults (5 fails / 300 s).
func NewRateLimiter(maxFails int, windowSecs float64) *RateLimiter {
	if maxFails <= 0 {
		maxFails = 5
	}
	if windowSecs <= 0 {
		windowSecs = 300
	}
	return &RateLimiter{
		Now:      time.Now,
		MaxFails: maxFails,
		Window:   windowSecs,
		fails:    make(map[string][]float64),
		locked:   make(map[string]lockEntry),
	}
}

func (r *RateLimiter) nowSecs() float64 {
	if r.Now == nil {
		return float64(time.Now().UnixNano()) / 1e9
	}
	return float64(r.Now().UnixNano()) / 1e9
}

func (r *RateLimiter) prune(now float64) {
	for k, v := range r.fails {
		if len(v) == 0 || now-v[len(v)-1] >= r.Window {
			delete(r.fails, k)
		}
	}
	for k, e := range r.locked {
		if now-e.until >= StrikeMemory {
			delete(r.locked, k)
		}
	}
}

// RetryAfter returns seconds until key may retry (0 if allowed now).
func (r *RateLimiter) RetryAfter(key string) int {
	now := r.nowSecs()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prune(now)
	e, ok := r.locked[key]
	if !ok {
		return 0
	}
	rem := int(e.until - now + 0.999)
	if rem < 0 {
		return 0
	}
	return rem
}

// TooMany reports whether key is currently locked out.
func (r *RateLimiter) TooMany(key string) bool {
	return r.RetryAfter(key) > 0
}

// RecordFail records one failed attempt for key.
func (r *RateLimiter) RecordFail(key string) {
	now := r.nowSecs()
	r.mu.Lock()
	defer r.mu.Unlock()
	var kept []float64
	for _, t := range r.fails[key] {
		if now-t < r.Window {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	if len(kept) >= r.MaxFails {
		strikes := r.locked[key].strikes
		dur := r.Window * float64(uint(1)<<min(strikes, 16))
		if dur > MaxLock {
			dur = MaxLock
		}
		r.locked[key] = lockEntry{until: now + dur, strikes: strikes + 1}
		delete(r.fails, key)
	} else {
		r.fails[key] = kept
	}
}

// Reset clears failure and lockout state for key.
func (r *RateLimiter) Reset(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.fails, key)
	delete(r.locked, key)
}

// WaitText formats a lockout duration ("5 minutes", "1 hour").
func WaitText(seconds int) string {
	if seconds >= 3600 {
		n := (seconds + 3599) / 3600
		if n == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", n)
	}
	n := max(1, (seconds+59)/60)
	if n == 1 {
		return "1 minute"
	}
	return fmt.Sprintf("%d minutes", n)
}

// NewTOTPSecret generates a 160-bit base32 secret (32 chars, no padding).
func NewTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}

// TOTPCode computes the 6-digit RFC 4226 / RFC 6238 code for a given time step.
func TOTPCode(secret string, step int64) (string, error) {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	key, err := enc.DecodeString(strings.ToUpper(strings.TrimRight(strings.TrimSpace(secret), "=")))
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key) //nolint:gosec // RFC 6238.
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	val := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", val%1_000_000), nil
}

// TOTPMatch returns the matching time step (current +/- 1) if valid and > afterStep.
// All candidates are compared in constant time.
func TOTPMatch(secret, code string, nowUnix int64, afterStep int64) (int64, bool) {
	cleaned := strings.ReplaceAll(strings.ReplaceAll(code, " ", ""), "-", "")
	if len(cleaned) != 6 {
		return 0, false
	}
	for i := 0; i < 6; i++ {
		if cleaned[i] < '0' || cleaned[i] > '9' {
			return 0, false
		}
	}
	step := nowUnix / TOTPStep
	var matched int64
	found := false
	for _, s := range []int64{step - 1, step, step + 1} {
		cand, err := TOTPCode(secret, s)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(cand), []byte(cleaned)) == 1 && s > afterStep {
			matched = s
			found = true
		}
	}
	return matched, found
}

// NewCSRFToken returns a 32-byte base64url random token (43 chars, matching Python secrets.token_urlsafe(32)).
func NewCSRFToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// VerifyCSRF compares two CSRF tokens in constant time.
func VerifyCSRF(expected, provided string) bool {
	if expected == "" || provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(provided)) == 1
}
