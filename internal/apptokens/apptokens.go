// Package apptokens lets the Windows and Android apps in. A token may look (scope "look"), also choose its own
// device's exit ("exit"), or also manage its own PC ("manage"). Only its hash is saved.
package apptokens

import (
	"cmp"
	"crypto/rand"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/jsonstate"
)

const (
	MaxTokens  = 10
	prefix     = "odk_"
	touchEvery = 60 // seconds between two notes of when a token was last used
)

// Token is a saved one.
type Token struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Hash     string `json:"hash"`
	Created  int64  `json:"created"`
	Expires  int64  `json:"expires"`
	Full     int64  `json:"full,omitempty"` // when it ends once Keep was called
	LastUsed int64  `json:"last_used"`
	LastIP   string `json:"last_ip"`
	Scope    string `json:"scope"`
	Device   string `json:"device"`
}

// Public is what a person may see of it.
func (t Token) Public() map[string]any {
	return map[string]any{
		"id": t.ID, "name": t.Name, "created": t.Created, "expires": t.Expires, "last_used": t.LastUsed, "last_ip": t.LastIP,
		"scope": t.Scope, "device": t.Device,
	}
}

// MayWrite is whether the scope allows more than looking.
func (t Token) MayWrite() bool { return t.Scope == "exit" || t.Scope == "manage" }

// Bearer is the token of an Authorization header. A request that has one is judged by it alone, never by a cookie.
func Bearer(header string) (token string, ok bool) {
	scheme, token, _ := strings.Cut(strings.TrimSpace(header), " ")
	return strings.TrimSpace(token), strings.EqualFold(scheme, "bearer")
}

// Store keeps the tokens.
type Store struct {
	path  string
	lock  jsonstate.SharedLock
	exits *auth.RequestLimiter
	other *auth.RequestLimiter
}

func NewStore(path string) *Store {
	return &Store{path: path, lock: jsonstate.SharedLock{Path: path + ".lock"}, exits: auth.NewRequestLimiter(10, time.Minute), other: auth.NewRequestLimiter(30, time.Minute)}
}

// change hands over the tokens that have not ended, and saves what it gets back; nil: nothing to save.
func (s *Store) change(do func(live []Token) []Token) error {
	return s.lock.With(func() error {
		var rows []Token
		_, _ = jsonstate.ReadJSON(s.path, &rows) // it logs what is wrong
		rows = slices.DeleteFunc(rows, func(t Token) bool { return t.Expires <= time.Now().Unix() })
		for i := range rows {
			rows[i].Scope = cmp.Or(rows[i].Scope, "look") // the first versions wrote none
		}
		if rows = do(rows); rows == nil {
			return nil
		}
		return jsonstate.WriteJSON(s.path, rows)
	})
}

var errFull = fmt.Errorf("At most %d connected apps are allowed. Revoke one first.", MaxTokens)

// EnsureRoom is an error when no more can be made.
func (s *Store) EnsureRoom() error {
	if len(s.List()) >= MaxTokens {
		return errFull
	}
	return nil
}

// Create makes a token for a year, which is shown once. On trial it ends after so many seconds, unless Keep is called
// first.
func (s *Store) Create(name, scope, device string, trial int64) (string, Token, error) {
	token, id, now := prefix+auth.NewToken(), make([]byte, 4), time.Now().Unix()
	_, _ = rand.Read(id)
	t := Token{ID: fmt.Sprintf("tok-%x", id), Name: name, Hash: auth.Hash(token), Created: now, Expires: now + 365*86400, Scope: scope, Device: device}
	if trial > 0 {
		t.Full, t.Expires = t.Expires, now+trial
	}
	full := false
	err := s.change(func(live []Token) []Token {
		if full = len(live) >= MaxTokens; full {
			return nil
		}
		return append(live, t)
	})
	if full {
		err = errFull
	}
	return token, t, err
}

func (s *Store) find(hash string, found func(live []Token, i int) []Token) {
	err := s.change(func(live []Token) []Token {
		for i, t := range live {
			if auth.Same(t.Hash, hash) {
				return found(live, i)
			}
		}
		return nil
	})
	if err != nil {
		log.Printf("app tokens: %v", err)
	}
}

// Verify is the token with this text, or nil. It notes once a minute that it was used, and from where.
func (s *Store) Verify(token, ip string) (t *Token) {
	s.find(auth.Hash(token), func(live []Token, i int) []Token {
		t = &live[i]
		if now := time.Now().Unix(); now-t.LastUsed >= touchEvery {
			t.LastUsed, t.LastIP = now, ip
			return live
		}
		return nil
	})
	return t
}

// Valid is whether a token still counts.
func (s *Store) Valid(t *Token) (ok bool) {
	s.find(t.Hash, func([]Token, int) []Token { ok = true; return nil })
	return ok
}

// List is every token, the newest first.
func (s *Store) List() (rows []Token) {
	_ = s.change(func(live []Token) []Token { rows = live; return nil })
	slices.SortStableFunc(rows, func(a, b Token) int { return cmp.Compare(b.Created, a.Created) })
	return rows
}

// Revoke ends every token that is meant, and is what they were.
func (s *Store) Revoke(meant func(Token) bool) (gone []Token, err error) {
	err = s.change(func(live []Token) []Token {
		left := []Token{}
		for _, t := range live {
			if meant(t) {
				gone = append(gone, t)
			} else {
				left = append(left, t)
			}
		}
		if len(gone) == 0 {
			return nil
		}
		return left
	})
	return gone, err
}

// Keep gives a token made on trial its full time.
func (s *Store) Keep(id string) error {
	return s.change(func(live []Token) []Token {
		for i, t := range live {
			if t.ID == id && t.Full > 0 {
				live[i].Expires, live[i].Full = t.Full, 0
				return live
			}
		}
		return nil
	})
}

// TakeExitChange allows ten exit changes for each token in any minute.
func (s *Store) TakeExitChange(id string) bool { return s.exits.Allow(id) }

// TakeChange allows a device thirty changes of one kind in any minute. Each is written to the disk and to the log of who did what.
func (s *Store) TakeChange(kind, id string) bool { return s.other.Allow(kind + " " + id) }
