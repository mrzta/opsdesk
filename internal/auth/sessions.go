package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"log"
	"sort"
	"time"

	"github.com/mrzta/opsdesk/internal/jsonstate"
)

const (
	MaxSessions     = 50
	SessionTouchSec = 60
	DefaultLifeSec  = 12 * 3600
)

// SessionEntry is one entry stored in sessions.json (keyed by SHA-256 of the raw session id).
type SessionEntry struct {
	Agent     string  `json:"agent"`
	IP        string  `json:"ip"`
	Created   float64 `json:"created"`
	Seen      float64 `json:"seen"`
	Confirmed float64 `json:"confirmed"`
}

// SessionRow is a SessionEntry annotated for UI display.
type SessionRow struct {
	SessionEntry
	Current bool `json:"current"`
}

// SessionStore persists signed-in browsers in sessions.json with hashed keys.
type SessionStore struct {
	pathFn   func() string
	Now      func() time.Time
	Lifetime float64
	lock     *jsonstate.SharedLock
}

// NewSessionStore creates a SessionStore at pathFn() with a 12-hour lifetime.
func NewSessionStore(pathFn func() string) *SessionStore {
	return &SessionStore{
		pathFn:   pathFn,
		Now:      time.Now,
		Lifetime: DefaultLifeSec,
		lock:     &jsonstate.SharedLock{Path: pathFn() + ".lock"},
	}
}

func (s *SessionStore) nowSecs() float64 {
	if s.Now == nil {
		return float64(time.Now().UnixNano()) / 1e9
	}
	return float64(s.Now().UnixNano()) / 1e9
}

func sessionKey(sid string) string {
	sum := sha256.Sum256([]byte(sid))
	return hex.EncodeToString(sum[:])
}

func (s *SessionStore) read() (map[string]*SessionEntry, error) {
	data := make(map[string]*SessionEntry)
	_, err := jsonstate.ReadJSON(s.pathFn(), &data)
	if err != nil {
		return make(map[string]*SessionEntry), err
	}
	return data, nil
}

func (s *SessionStore) write(data map[string]*SessionEntry) error {
	return jsonstate.WriteJSON(s.pathFn(), data)
}

func (s *SessionStore) live(data map[string]*SessionEntry, now float64) map[string]*SessionEntry {
	out := make(map[string]*SessionEntry, len(data))
	for k, v := range data {
		if v != nil && now-v.Created < s.Lifetime {
			out[k] = v
		}
	}
	return out
}

// Create records a new session and returns its raw unhashed session id.
func (s *SessionStore) Create(agent, ip string) (string, error) {
	now := s.nowSecs()
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	sid := base64.RawURLEncoding.EncodeToString(buf)
	if len(agent) > 300 {
		agent = agent[:300]
	}
	err := s.lock.With(func() error {
		data, _ := s.read()
		data = s.live(data, now)
		data[sessionKey(sid)] = &SessionEntry{
			Agent:     agent,
			IP:        ip,
			Created:   now,
			Seen:      now,
			Confirmed: now,
		}
		if len(data) > MaxSessions {
			keys := make([]string, 0, len(data))
			for k := range data {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool {
				return data[keys[i]].Seen < data[keys[j]].Seen
			})
			for i := 0; i < len(data)-MaxSessions; i++ {
				delete(data, keys[i])
			}
		}
		return s.write(data)
	})
	return sid, err
}

// CheckAndTouch verifies sid is live and updates seen/ip at most once a minute or on IP change.
func (s *SessionStore) CheckAndTouch(sid, ip string) bool {
	if sid == "" {
		return false
	}
	now := s.nowSecs()
	key := sessionKey(sid)
	ok := false
	_ = s.lock.With(func() error {
		data, _ := s.read()
		e := data[key]
		if e == nil || now-e.Created >= s.Lifetime {
			return nil
		}
		ok = true
		if ip != "" && (now-e.Seen >= SessionTouchSec || e.IP != ip) {
			e.Seen = now
			e.IP = ip
			if err := s.write(data); err != nil {
				log.Printf("cannot note when a browser was last seen: %v", err)
			}
		}
		return nil
	})
	return ok
}

// Valid reports whether sid is a live session.
func (s *SessionStore) Valid(sid string) bool {
	if sid == "" {
		return false
	}
	now := s.nowSecs()
	key := sessionKey(sid)
	ok := false
	_ = s.lock.With(func() error {
		data, _ := s.read()
		e := data[key]
		ok = e != nil && now-e.Created < s.Lifetime
		return nil
	})
	return ok
}

// Touch updates last-seen time/ip for sid (throttled to 60 s unless IP changed).
func (s *SessionStore) Touch(sid, ip string) {
	if sid == "" {
		return
	}
	now := s.nowSecs()
	key := sessionKey(sid)
	_ = s.lock.With(func() error {
		data, _ := s.read()
		e := data[key]
		if e != nil && (now-e.Seen >= SessionTouchSec || e.IP != ip) {
			e.Seen = now
			e.IP = ip
			if err := s.write(data); err != nil {
				log.Printf("cannot note when a browser was last seen: %v", err)
			}
		}
		return nil
	})
}

// Confirm marks the session as having just re-confirmed identity.
func (s *SessionStore) Confirm(sid string) {
	if sid == "" {
		return
	}
	now := s.nowSecs()
	key := sessionKey(sid)
	_ = s.lock.With(func() error {
		data, _ := s.read()
		e := data[key]
		if e != nil {
			e.Confirmed = now
			return s.write(data)
		}
		return nil
	})
}

// Confirmed reports whether sid is live and recently confirmed (within ConfirmSecs).
func (s *SessionStore) Confirmed(sid string) bool {
	if !s.Valid(sid) {
		return false
	}
	now := s.nowSecs()
	key := sessionKey(sid)
	ok := false
	_ = s.lock.With(func() error {
		data, _ := s.read()
		e := data[key]
		ok = e != nil && now-e.Confirmed < ConfirmSecs
		return nil
	})
	return ok
}

// RenewConfirmed refreshes confirmation timestamp if not already expired.
func (s *SessionStore) RenewConfirmed(sid string) bool {
	if !s.Confirmed(sid) {
		return false
	}
	s.Confirm(sid)
	return true
}

// EndOthers removes every session except sid.
func (s *SessionStore) EndOthers(sid string) error {
	keep := sessionKey(sid)
	return s.lock.With(func() error {
		data, _ := s.read()
		kept := make(map[string]*SessionEntry)
		if e, ok := data[keep]; ok {
			kept[keep] = e
		}
		return s.write(kept)
	})
}

// Listing returns all live sessions sorted by Seen descending.
func (s *SessionStore) Listing(currentSID string) []SessionRow {
	now := s.nowSecs()
	cur := ""
	if currentSID != "" {
		cur = sessionKey(currentSID)
	}
	var rows []SessionRow
	_ = s.lock.With(func() error {
		data, _ := s.read()
		live := s.live(data, now)
		rows = make([]SessionRow, 0, len(live))
		for k, v := range live {
			rows = append(rows, SessionRow{
				SessionEntry: *v,
				Current:      k == cur,
			})
		}
		return nil
	})
	sort.Slice(rows, func(i, j int) bool {
		return rows[i].Seen > rows[j].Seen
	})
	return rows
}

// End removes a single session by raw sid.
func (s *SessionStore) End(sid string) error {
	if sid == "" {
		return nil
	}
	key := sessionKey(sid)
	return s.lock.With(func() error {
		data, _ := s.read()
		if _, ok := data[key]; ok {
			delete(data, key)
			return s.write(data)
		}
		return nil
	})
}

// EndAll removes all sessions and returns how many were removed.
func (s *SessionStore) EndAll() (int, error) {
	var n int
	err := s.lock.With(func() error {
		data, _ := s.read()
		n = len(data)
		return s.write(map[string]*SessionEntry{})
	})
	return n, err
}
