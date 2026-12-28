// Package apptokens ports companion app tokens and Bearer authorization rules
// from opsdesk/services/app_tokens.py and opsdesk/web/app_token_auth.py.
//
// Tokens carry 256 random bits with an `odk_` prefix. Only the SHA-256 hex hash
// is stored in app-tokens.json (0600, atomic write under SharedLock).
package apptokens

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/jsonstate"
)

const (
	Prefix            = "odk_"
	DefaultExpiryDays = 90
	MaxTokens         = 10
	TouchEvery        = 60
)

var (
	AllowedExpiryDays = map[int]bool{30: true, 90: true, 365: true}
	Scopes            = map[string]bool{"look": true, "exit": true, "manage": true}
	nameRe            = regexp.MustCompile(`^[\w .()/-]{1,60}$`)
	// TokenIDRe matches `tok-` followed by 8 lowercase hex chars.
	TokenIDRe = regexp.MustCompile(`^tok-[0-9a-f]{8}$`)

	// AllowedReadOps matches ALLOWED_OPS in opsdesk/web/app_token_auth.py.
	AllowedReadOps = map[string]bool{"app.status": true}

	// AllowedWriteOps matches ALLOWED_WRITES + WRITE_SCOPES.
	AllowedWriteOps = map[string]map[string]bool{
		"app.set_exit": {"exit": true, "manage": true},
		"logs.send":    {"exit": true, "manage": true},
	}
)

// Token represents a stored app token record in app-tokens.json.
type Token struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Hash     string `json:"hash"`
	Created  int64  `json:"created"`
	Expires  int64  `json:"expires"`
	Full     int64  `json:"full,omitempty"`
	LastUsed int64  `json:"last_used"`
	LastIP   string `json:"last_ip"`
	Scope    string `json:"scope"`
	Device   string `json:"device"`
}

// Public returns a copy with the hash omitted for API responses.
func (t Token) Public() map[string]any {
	scope := t.Scope
	if scope == "" {
		scope = "look"
	}
	return map[string]any{
		"id":        t.ID,
		"name":      t.Name,
		"created":   t.Created,
		"expires":   t.Expires,
		"last_used": t.LastUsed,
		"last_ip":   t.LastIP,
		"scope":     scope,
		"device":    t.Device,
	}
}

// HashToken returns the lowercase SHA-256 hex digest of raw.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// CleanName trims and validates a token display name.
func CleanName(name string) (string, error) {
	clean := strings.Join(strings.Fields(name), " ")
	if clean == "" || !nameRe.MatchString(clean) {
		return "", fmt.Errorf("Enter a short name for this app (letters, numbers, spaces, . - _ /).")
	}
	return clean, nil
}

// ExtractBearerToken reports (headerPresent, token). When Authorization begins
// with "Bearer" (case-insensitive), the request is judged solely by the token
// and never falls back to a browser session cookie.
func ExtractBearerToken(authHeader string) (bool, string) {
	raw := strings.TrimSpace(authHeader)
	if raw == "" {
		return false, ""
	}
	scheme, rest, _ := strings.Cut(raw, " ")
	if !strings.EqualFold(scheme, "bearer") {
		return false, ""
	}
	return true, strings.TrimSpace(rest)
}

// WriteScopeAllowed reports whether tok's scope may POST opID.
func WriteScopeAllowed(tok *Token, opID string) bool {
	if tok == nil {
		return false
	}
	scope := tok.Scope
	if scope == "" {
		scope = "look"
	}
	return AllowedWriteOps[opID][scope]
}

// Store manages app-tokens.json under a cross-process SharedLock.
type Store struct {
	Path string
	Now  func() time.Time
	lock jsonstate.SharedLock

	mu    sync.Mutex
	exits map[string][]time.Time // exit changes of the last minute, by token
}

// NewStore creates a Store backed by path.
func NewStore(path string) *Store {
	return &Store{
		Path: path,
		Now:  time.Now,
		lock: jsonstate.SharedLock{Path: path + ".lock"},
	}
}

func (s *Store) nowUnix() int64 {
	if s.Now == nil {
		return time.Now().Unix()
	}
	return s.Now().Unix()
}

func (s *Store) readLocked() []Token {
	var rows []Token
	_, _ = jsonstate.ReadJSON(s.Path, &rows)
	if rows == nil {
		return []Token{}
	}
	return rows
}

func (s *Store) writeLocked(rows []Token) error {
	return jsonstate.WriteJSON(s.Path, rows)
}

// Create validates inputs, appends a new token, and returns (rawToken, record).
func (s *Store) Create(name string, expiryDays int, scope, device string) (string, Token, error) {
	return s.CreateOnTrial(name, expiryDays, scope, device, 0)
}

// CreateOnTrial makes a token that ends after trial seconds, unless Keep is called first.
func (s *Store) CreateOnTrial(name string, expiryDays int, scope, device string, trial int64) (string, Token, error) {
	if !AllowedExpiryDays[expiryDays] {
		return "", Token{}, fmt.Errorf("Expiry must be 30, 90, or 365 days.")
	}
	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope == "" {
		scope = "look"
	}
	if !Scopes[scope] {
		return "", Token{}, fmt.Errorf("Scope must be look, exit, or manage.")
	}
	device = strings.TrimSpace(device)
	if scope != "look" && device == "" {
		return "", Token{}, fmt.Errorf("Choose the device this app token belongs to.")
	}
	clean, err := CleanName(name)
	if err != nil {
		return "", Token{}, err
	}

	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		return "", Token{}, err
	}
	idBytes := make([]byte, 4)
	if _, err := rand.Read(idBytes); err != nil {
		return "", Token{}, err
	}
	raw := Prefix + base64.RawURLEncoding.EncodeToString(rawBytes)
	now := s.nowUnix()
	if scope == "look" {
		device = ""
	}
	row := Token{
		ID:      "tok-" + hex.EncodeToString(idBytes),
		Name:    clean,
		Hash:    HashToken(raw),
		Created: now,
		Expires: now + int64(expiryDays)*86400,
		Scope:   scope,
		Device:  device,
	}
	if trial > 0 {
		row.Full, row.Expires = row.Expires, now+trial
	}

	err = s.lock.With(func() error {
		rows := s.readLocked()
		active := make([]Token, 0, len(rows)+1)
		for _, r := range rows {
			if r.Expires > now {
				active = append(active, r)
			}
		}
		if len(active) >= MaxTokens {
			return fmt.Errorf("At most %d connected apps are allowed. Revoke one first.", MaxTokens)
		}
		active = append(active, row)
		return s.writeLocked(active)
	})
	if err != nil {
		return "", Token{}, err
	}
	return raw, row, nil
}

// Verify checks a raw Bearer token in constant time and updates last_used/last_ip
// at most once every TouchEvery seconds.
func (s *Store) Verify(raw, ip string) *Token {
	if !strings.HasPrefix(raw, Prefix) || len(raw) < len(Prefix)+20 {
		return nil
	}
	wantHash := HashToken(raw)
	now := s.nowUnix()
	var matched *Token

	_ = s.lock.With(func() error {
		rows := s.readLocked()
		dirty := false
		for i := range rows {
			if rows[i].Expires <= now {
				continue
			}
			if subtle.ConstantTimeCompare([]byte(rows[i].Hash), []byte(wantHash)) == 1 {
				// Python opsdesk/services/app_tokens.py: write at most once every TOUCH_EVERY (60 s),
				// even when the address changes.
				if now-rows[i].LastUsed >= TouchEvery {
					rows[i].LastUsed = now
					rows[i].LastIP = ip
					dirty = true
				}
				cp := rows[i]
				matched = &cp
			}
		}
		if dirty {
			_ = s.writeLocked(rows)
		}
		return nil
	})
	return matched
}

// ValidHash reports whether a token hash is currently active and unexpired.
func (s *Store) ValidHash(hash string) bool {
	if hash == "" {
		return false
	}
	now := s.nowUnix()
	found := false
	_ = s.lock.With(func() error {
		for _, r := range s.readLocked() {
			if r.Expires <= now {
				continue
			}
			if subtle.ConstantTimeCompare([]byte(r.Hash), []byte(hash)) == 1 {
				found = true
			}
		}
		return nil
	})
	return found
}

// Revoke removes one token by ID. Returns true if found.
func (s *Store) Revoke(id string) bool {
	if !TokenIDRe.MatchString(id) {
		return false
	}
	removed := false
	_ = s.lock.With(func() error {
		rows := s.readLocked()
		kept := make([]Token, 0, len(rows))
		for _, r := range rows {
			if r.ID == id {
				removed = true
				continue
			}
			kept = append(kept, r)
		}
		if removed {
			return s.writeLocked(kept)
		}
		return nil
	})
	return removed
}

// Check validates token creation inputs without modifying the file.
func (s *Store) Check(name string, expiryDays int, scope, device string) error {
	if !AllowedExpiryDays[expiryDays] {
		return fmt.Errorf("Expiry must be 30, 90, or 365 days.")
	}
	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope == "" {
		scope = "look"
	}
	if !Scopes[scope] {
		return fmt.Errorf("Scope must be look, exit, or manage.")
	}
	device = strings.TrimSpace(device)
	if scope != "look" && device == "" {
		return fmt.Errorf("Choose the device this app token belongs to.")
	}
	_, err := CleanName(name)
	return err
}

// EnsureRoom checks that fewer than MaxTokens active tokens exist.
func (s *Store) EnsureRoom() error {
	now := s.nowUnix()
	return s.lock.With(func() error {
		active := 0
		for _, r := range s.readLocked() {
			if r.Expires > now {
				active++
			}
		}
		if active >= MaxTokens {
			return fmt.Errorf("At most %d connected apps are allowed. Revoke one first.", MaxTokens)
		}
		return nil
	})
}

// RevokeNamed removes one token by ID and returns its name (or "", false if not found).
func (s *Store) RevokeNamed(id string) (string, bool) {
	if !TokenIDRe.MatchString(id) {
		return "", false
	}
	var name string
	removed := false
	_ = s.lock.With(func() error {
		rows := s.readLocked()
		kept := make([]Token, 0, len(rows))
		for _, r := range rows {
			if r.ID == id {
				name = r.Name
				removed = true
				continue
			}
			kept = append(kept, r)
		}
		if removed {
			return s.writeLocked(kept)
		}
		return nil
	})
	return name, removed
}

// RevokeAll removes all app tokens and returns how many were removed.
func (s *Store) RevokeAll() int {
	n := 0
	_ = s.lock.With(func() error {
		rows := s.readLocked()
		n = len(rows)
		return s.writeLocked([]Token{})
	})
	return n
}

// List returns active token metadata (never hashes).
func (s *Store) List() []map[string]any {
	now := s.nowUnix()
	var out []map[string]any
	_ = s.lock.With(func() error {
		for _, r := range s.readLocked() {
			if r.Expires > now {
				out = append(out, r.Public())
			}
		}
		return nil
	})
	if out == nil {
		return []map[string]any{}
	}
	slices.SortStableFunc(out, func(a, b map[string]any) int { // the newest first
		return cmp.Compare(b["created"].(int64), a["created"].(int64))
	})
	return out
}

// RevokeDevice ends the tokens of a device (only those called name, if given), but not keep.
func (s *Store) RevokeDevice(device, name, keep string) error {
	return s.lock.With(func() error {
		rows := s.readLocked()
		kept := slices.DeleteFunc(slices.Clone(rows), func(r Token) bool {
			return r.Device == device && (name == "" || r.Name == name) && r.ID != keep
		})
		if len(kept) == len(rows) {
			return nil
		}
		return s.writeLocked(kept)
	})
}

// Keep gives a token made on trial its full time.
func (s *Store) Keep(id string) error {
	return s.lock.With(func() error {
		rows := s.readLocked()
		i := slices.IndexFunc(rows, func(r Token) bool { return r.ID == id && r.Full > 0 })
		if i < 0 {
			return nil
		}
		rows[i].Expires, rows[i].Full = rows[i].Full, 0
		return s.writeLocked(rows)
	})
}

// TakeExitChange allows ten exit changes for each token in any minute.
func (s *Store) TakeExitChange(id string) bool {
	now := time.Unix(s.nowUnix(), 0)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.exits == nil {
		s.exits = map[string][]time.Time{}
	}
	recent := slices.DeleteFunc(s.exits[id], func(t time.Time) bool { return now.Sub(t) >= time.Minute })
	allowed := len(recent) < 10
	if allowed {
		recent = append(recent, now)
	}
	s.exits[id] = recent
	return allowed
}
