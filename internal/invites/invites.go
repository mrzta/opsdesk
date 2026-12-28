// Package invites ports one-time invite link storage, hashing, and rate limiting
// from opsdesk/services/invites.py. Only SHA-256 hashes of tokens are stored.
package invites

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/jsonstate"
)

const (
	DefaultTTL = "24h"
	GrantSecs  = 10 * 60
	PruneSecs  = 30 * 86400
	MaxAgent   = 300
)

var TTLs = map[string]int64{
	"1h":  3600,
	"24h": 86400,
	"7d":  7 * 86400,
}

var TokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{20,256}$`)

// TokenHash returns the lowercase SHA-256 hex digest of an invite token.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NewToken generates a cryptographically random URL-safe invite token.
func NewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Record represents a stored invite record (keyed by TokenHash in invites.json).
type Record struct {
	Client    string `json:"client"`
	Created   int64  `json:"created"`
	Expires   int64  `json:"expires"`
	UsedAt    int64  `json:"used_at,omitempty"`
	RevokedAt int64  `json:"revoked_at,omitempty"`
	GrantEnd  int64  `json:"grant_until,omitempty"`
	Agent     string `json:"agent,omitempty"`
}

// State returns active | used | expired | revoked | unknown.
func State(rec *Record, now int64) string {
	if rec == nil {
		return "unknown"
	}
	if rec.RevokedAt != 0 {
		return "revoked"
	}
	if rec.UsedAt != 0 {
		return "used"
	}
	if rec.Expires <= now {
		return "expired"
	}
	return "active"
}

// RequestLimiter caps requests per key within a sliding window.
type RequestLimiter struct {
	Now         func() time.Time
	MaxRequests int
	Window      float64

	mu   sync.Mutex
	hits map[string][]float64
}

// NewRequestLimiter constructs a RequestLimiter with Python defaults (30 req / 600 s).
func NewRequestLimiter(maxReq int, windowSecs float64) *RequestLimiter {
	if maxReq <= 0 {
		maxReq = 30
	}
	if windowSecs <= 0 {
		windowSecs = 600
	}
	return &RequestLimiter{
		Now:         time.Now,
		MaxRequests: maxReq,
		Window:      windowSecs,
		hits:        make(map[string][]float64),
	}
}

// Allow reports whether key may proceed and records the hit if allowed.
func (l *RequestLimiter) Allow(key string) bool {
	nowFn := l.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := float64(nowFn().UnixNano()) / 1e9
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.hits) > 4096 {
		for k, v := range l.hits {
			if len(v) == 0 || now-v[len(v)-1] >= l.Window {
				delete(l.hits, k)
			}
		}
	}
	var recent []float64
	for _, t := range l.hits[key] {
		if now-t < l.Window {
			recent = append(recent, t)
		}
	}
	allowed := len(recent) < l.MaxRequests
	if allowed {
		recent = append(recent, now)
	}
	l.hits[key] = recent
	return allowed
}

type storeFile struct {
	Invites map[string]*Record `json:"invites"`
}

// Store persists hashed invite records in invites.json (atomic 0600 writes).
type Store struct {
	Path string
	Now  func() time.Time
	mu   sync.Mutex
}

func (s *Store) nowUnix() int64 {
	if s.Now == nil {
		return time.Now().Unix()
	}
	return s.Now().Unix()
}

// Create generates a new invite token for client, stores only its SHA-256 hash, and returns the raw token.
func (s *Store) Create(client, ttlKey string) (string, *Record, error) {
	secs, ok := TTLs[ttlKey]
	if !ok {
		return "", nil, fmt.Errorf("unknown TTL %q", ttlKey)
	}
	token, err := NewToken()
	if err != nil {
		return "", nil, err
	}
	now := s.nowUnix()
	rec := &Record{
		Client:  client,
		Created: now,
		Expires: now + secs,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data := s.loadLocked()
	data.Invites[TokenHash(token)] = rec
	if err := s.saveLocked(data, now); err != nil {
		return "", nil, err
	}
	return token, rec, nil
}

// Lookup returns the invite record for token, or nil if unknown.
func (s *Store) Lookup(token string) *Record {
	if !TokenRe.MatchString(token) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked().Invites[TokenHash(token)]
}

func (s *Store) loadLocked() storeFile {
	var data storeFile
	_, _ = jsonstate.ReadJSON(s.Path, &data)
	if data.Invites == nil {
		data.Invites = map[string]*Record{}
	}
	return data
}

func (s *Store) saveLocked(data storeFile, now int64) error {
	for h, r := range data.Invites {
		end := r.Expires
		if r.RevokedAt != 0 && r.RevokedAt < end {
			end = r.RevokedAt
		}
		if r.UsedAt != 0 && r.UsedAt < end {
			end = r.UsedAt
		}
		if now-end > PruneSecs {
			delete(data.Invites, h)
		}
	}
	return jsonstate.WriteJSON(s.Path, data)
}
