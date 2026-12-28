// Package invites ports one-time invite link storage, hashing, and rate limiting
// from opsdesk/services/invites.py. Only SHA-256 hashes of tokens are stored.
package invites

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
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

// TTLLabels are the same in words.
var TTLLabels = map[string]string{"1h": "1 hour", "24h": "24 hours", "7d": "7 days"}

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

// Record is one link in invites.json, under its id. The token itself is never stored.
type Record struct {
	ID        string `json:"id"`
	Client    string `json:"client"`
	TokenHash string `json:"token_hash"`
	Created   int64  `json:"created"`
	Expires   int64  `json:"expires"`
	UsedAt    int64  `json:"used_at"`
	UsedIP    string `json:"used_ip"`
	UsedAgent string `json:"used_agent"`
	RevokedAt int64  `json:"revoked_at"`
	CreatedBy string `json:"created_by"`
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
	Version int                `json:"version"`
	Invites map[string]*Record `json:"invites"`
}

// Store keeps the links in invites.json, the same file as the Python server's.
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

func (s *Store) load() map[string]*Record {
	var data storeFile
	_, _ = jsonstate.ReadJSON(s.Path, &data)
	out := map[string]*Record{}
	for id, rec := range data.Invites {
		if rec != nil {
			out[id] = rec
		}
	}
	return out
}

// save drops links that ended a month ago, so the file cannot grow without bound.
func (s *Store) save(records map[string]*Record) error {
	now := s.nowUnix()
	for id, r := range records {
		if now > max(r.Expires, r.UsedAt, r.RevokedAt)+PruneSecs {
			delete(records, id)
		}
	}
	return jsonstate.WriteJSON(s.Path, storeFile{Version: 1, Invites: records})
}

// Create makes a link and returns its token, which is shown once. An earlier link of this device ends.
func (s *Store) Create(client, ttl, createdBy string) (*Record, string, error) {
	secs, ok := TTLs[ttl]
	if !ok {
		secs = TTLs[DefaultTTL]
	}
	token, err := NewToken()
	if err != nil {
		return nil, "", err
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowUnix()
	records := s.load()
	revoke(records, client, now)
	rec := &Record{
		ID: "inv-" + hex.EncodeToString(id), Client: client, TokenHash: TokenHash(token),
		Created: now, Expires: now + secs, CreatedBy: createdBy,
	}
	records[rec.ID] = rec
	if err := s.save(records); err != nil {
		return nil, "", err
	}
	return rec, token, nil
}

func revoke(records map[string]*Record, client string, now int64) (changed bool) {
	for _, r := range records {
		if r.Client == client && r.RevokedAt == 0 {
			r.RevokedAt, changed = now, true
		}
	}
	return changed
}

// Get is the link with this id, or nil.
func (s *Store) Get(id string) *Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()[id]
}

// Lookup is the link of this token, or nil.
func (s *Store) Lookup(token string) *Record {
	if !TokenRe.MatchString(token) {
		return nil
	}
	want := []byte(TokenHash(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.load() {
		if subtle.ConstantTimeCompare([]byte(r.TokenHash), want) == 1 {
			return r
		}
	}
	return nil
}

// Revoke ends one link; false when there is none, or it had ended.
func (s *Store) Revoke(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	records := s.load()
	r := records[id]
	if r == nil || r.RevokedAt != 0 {
		return false, nil
	}
	r.RevokedAt = s.nowUnix()
	return true, s.save(records)
}

// RevokeClient ends every link of a device.
func (s *Store) RevokeClient(client string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	records := s.load()
	if !revoke(records, client, s.nowUnix()) {
		return nil
	}
	return s.save(records)
}

var control = regexp.MustCompile(`[\x00-\x1f\x7f]`)

// MarkUsed uses the link up. Nil when somebody else was first, or it was revoked.
func (s *Store) MarkUsed(id, ip, agent string) (*Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	records := s.load()
	r := records[id]
	if r == nil || r.UsedAt != 0 || r.RevokedAt != 0 {
		return nil, nil
	}
	cut := func(text string, n int) string {
		if runes := []rune(text); len(runes) > n {
			return string(runes[:n])
		}
		return text
	}
	r.UsedAt, r.UsedIP, r.UsedAgent = s.nowUnix(), cut(ip, 64), cut(control.ReplaceAllString(agent, " "), MaxAgent)
	return r, s.save(records)
}

// ForClient is the newest link of a device that was not revoked, or nil.
func (s *Store) ForClient(client string) *Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *Record
	for _, r := range s.load() {
		if r.Client == client && r.RevokedAt == 0 && (best == nil || r.Created > best.Created) {
			best = r
		}
	}
	return best
}
