// Package invites keeps the one-time links that let a device fetch its own profile, or a person a login for the apps. Only a hash of each
// is saved.
package invites

import (
	"crypto/rand"
	"fmt"
	"maps"
	"regexp"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/jsonstate"
)

const (
	DefaultTTL = "24h"
	GrantSecs  = 10 * 60    // a browser that opened its link may fetch the profile
	forgetSecs = 30 * 86400 // after a link ended
)

// TTL is how long a link can wait to be opened.
type TTL struct {
	Secs  int64
	Label string
}

// TTLs are the ones to choose from.
var TTLs = map[string]TTL{"1h": {3600, "1 hour"}, "24h": {86400, "24 hours"}, "3d": {3 * 86400, "3 days"}, "7d": {7 * 86400, "7 days"}}

// Record is one link in invites.json, under its id.
type Record struct {
	ID        string `json:"id"`
	Client    string `json:"client"`
	Person    string `json:"person,omitempty"` // instead of a device
	TokenHash string `json:"token_hash"`
	Created   int64  `json:"created"`
	Expires   int64  `json:"expires"`
	UsedAt    int64  `json:"used_at"`
	UsedIP    string `json:"used_ip"`
	UsedAgent string `json:"used_agent"`
	RevokedAt int64  `json:"revoked_at"`
	CreatedBy string `json:"created_by"`
}

// State is active, used, expired or revoked.
func (r *Record) State() string {
	switch {
	case r.RevokedAt != 0:
		return "revoked"
	case r.UsedAt != 0:
		return "used"
	case r.Expires <= time.Now().Unix():
		return "expired"
	}
	return "active"
}

// Store keeps the links.
type Store struct {
	path string
	mu   sync.Mutex
}

func NewStore(path string) *Store { return &Store{path: path} }

type file struct {
	Version int                `json:"version"`
	Invites map[string]*Record `json:"invites"`
}

// change hands over the links, and saves them when that says so.
func (s *Store) change(do func(links map[string]*Record) (save bool)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data := file{Invites: map[string]*Record{}}
	_, _ = jsonstate.ReadJSON(s.path, &data) // it logs what is wrong
	maps.DeleteFunc(data.Invites, func(_ string, r *Record) bool {
		return r == nil || time.Now().Unix() > max(r.Expires, r.UsedAt, r.RevokedAt)+forgetSecs
	})
	if !do(data.Invites) {
		return nil
	}
	data.Version = 1
	return jsonstate.WriteJSON(s.path, data)
}

// revoke ends the links of a device or a person, and is the one that still counted.
func revoke(links map[string]*Record, client, person string) (ended *Record) {
	for _, r := range links {
		if r.Client == client && r.Person == person && r.RevokedAt == 0 {
			r.RevokedAt, ended = time.Now().Unix(), r
		}
	}
	return ended
}

// Create makes a link for a device or a person, and is its token, which is shown once. An earlier link for the same one ends.
func (s *Store) Create(client, person, ttl, by string) (*Record, string, error) {
	token, id, now := auth.NewToken(), make([]byte, 8), time.Now().Unix()
	_, _ = rand.Read(id)
	r := &Record{
		ID: fmt.Sprintf("inv-%x", id), Client: client, Person: person, TokenHash: auth.Hash(token), Created: now, Expires: now + TTLs[ttl].Secs, CreatedBy: by,
	}
	return r, token, s.change(func(links map[string]*Record) bool {
		revoke(links, client, person)
		links[r.ID] = r
		return true
	})
}

func (s *Store) find(token string, found func(r *Record) (save bool)) error {
	hash := auth.Hash(token)
	return s.change(func(links map[string]*Record) bool {
		for _, r := range links {
			if auth.Same(r.TokenHash, hash) {
				return found(r)
			}
		}
		return false
	})
}

// Lookup is the link of this token, or nil.
func (s *Store) Lookup(token string) (link *Record) {
	_ = s.find(token, func(r *Record) bool { link = r; return false })
	return link
}

// Last is the newest link of each person that was not taken back.
func (s *Store) Last() map[string]Record {
	out := map[string]Record{}
	_ = s.change(func(links map[string]*Record) bool {
		for _, r := range links {
			if had, ok := out[r.Person]; r.Person != "" && r.RevokedAt == 0 && (!ok || r.Created > had.Created) {
				out[r.Person] = *r
			}
		}
		return false
	})
	return out
}

// RevokeClient ends the links of a device, and is the one that still counted, if any.
func (s *Store) RevokeClient(client string) (ended *Record, err error) { return s.end(client, "") }

// RevokePerson ends the links of a person.
func (s *Store) RevokePerson(person string) error {
	_, err := s.end("", person)
	return err
}

func (s *Store) end(client, person string) (ended *Record, err error) {
	err = s.change(func(links map[string]*Record) bool {
		ended = revoke(links, client, person)
		return ended != nil
	})
	return ended, err
}

var control = regexp.MustCompile(`[\x00-\x1f\x7f]`)

// Open uses the link up; false when somebody else was first, or it ended.
func (s *Store) Open(token, ip, agent string) (opened bool, err error) {
	err = s.find(token, func(r *Record) bool {
		if opened = r.State() == "active"; opened {
			agent = control.ReplaceAllString(agent, " ")
			r.UsedAt, r.UsedIP, r.UsedAgent = time.Now().Unix(), ip, string([]rune(agent)[:min(len([]rune(agent)), 300)])
		}
		return opened
	})
	return opened, err
}

// GiveBack makes a link that was used up good again: what it was for did not come of it.
func (s *Store) GiveBack(id string) error {
	return s.change(func(links map[string]*Record) bool {
		r := links[id]
		if r != nil {
			r.UsedAt, r.UsedIP, r.UsedAgent = 0, "", ""
		}
		return r != nil
	})
}
