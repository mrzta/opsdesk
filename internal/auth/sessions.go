package auth

import (
	"cmp"
	"log"
	"maps"
	"slices"
	"time"

	"github.com/mrzta/opsdesk/internal/jsonstate"
)

const (
	maxSessions  = 50
	touchEvery   = 60  // seconds between two notes of when a browser was last seen
	confirmedFor = 600 // seconds in which nobody is asked again who is there
)

// SessionEntry is a signed-in browser, in sessions.json under the hash of its id.
type SessionEntry struct {
	Agent     string  `json:"agent"`
	IP        string  `json:"ip"`
	Created   float64 `json:"created"`
	Seen      float64 `json:"seen"`
	Confirmed float64 `json:"confirmed"`
}

// SessionStore keeps the signed-in browsers.
type SessionStore struct {
	path string
	lock jsonstate.SharedLock
}

func NewSessionStore(path string) *SessionStore {
	return &SessionStore{path: path, lock: jsonstate.SharedLock{Path: path + ".lock"}}
}

func seconds() float64 { return float64(time.Now().UnixNano()) / 1e9 }

// change hands over the sessions that have not ended, and saves them when that says so.
func (s *SessionStore) change(do func(live map[string]*SessionEntry) (save bool)) error {
	return s.lock.With(func() error {
		live := map[string]*SessionEntry{}
		_, _ = jsonstate.ReadJSON(s.path, &live) // it logs what is wrong
		// A session ends when the browser was not seen for a while, and after a week whatever it did.
		maps.DeleteFunc(live, func(_ string, e *SessionEntry) bool {
			return e == nil || seconds()-e.Seen >= signedInFor.Seconds() || seconds()-e.Created >= signedInAtMost.Seconds()
		})
		if !do(live) {
			return nil
		}
		return jsonstate.WriteJSON(s.path, live)
	})
}

// Create is the id of a new session; only its hash is kept.
func (s *SessionStore) Create(agent, ip string) (string, error) {
	sid, now := NewToken(), seconds()
	return sid, s.change(func(live map[string]*SessionEntry) bool {
		live[Hash(sid)] = &SessionEntry{agent[:min(len(agent), 300)], ip, now, now, now}
		for len(live) > maxSessions {
			delete(live, slices.MinFunc(slices.Collect(maps.Keys(live)), func(a, b string) int { return cmp.Compare(live[a].Seen, live[b].Seen) }))
		}
		return true
	})
}

// CheckAndTouch is whether the session goes on, and notes once a minute that it was seen, and from where.
func (s *SessionStore) CheckAndTouch(sid, ip string) (ok bool) {
	err := s.change(func(live map[string]*SessionEntry) bool {
		e, now := live[Hash(sid)], seconds()
		if ok = e != nil; !ok || now-e.Seen < touchEvery && e.IP == ip {
			return false
		}
		e.Seen, e.IP = now, ip
		return true
	})
	if err != nil {
		log.Printf("cannot note when a browser was last seen: %v", err)
	}
	return ok
}

// Confirm notes that the person at this browser showed again who they are.
func (s *SessionStore) Confirm(sid string) {
	_ = s.change(func(live map[string]*SessionEntry) bool {
		e := live[Hash(sid)]
		if e != nil {
			e.Confirmed = seconds()
		}
		return e != nil
	})
}

// Confirmed is whether that was within the last ten minutes.
func (s *SessionStore) Confirmed(sid string) (ok bool) {
	_ = s.change(func(live map[string]*SessionEntry) bool {
		e := live[Hash(sid)]
		ok = e != nil && seconds()-e.Confirmed < confirmedFor
		return false
	})
	return ok
}

// Listing is every session, the one seen last first, and which of them is this one.
func (s *SessionStore) Listing(sid string) (rows []*SessionEntry, current *SessionEntry) {
	_ = s.change(func(live map[string]*SessionEntry) bool {
		rows, current = slices.Collect(maps.Values(live)), live[Hash(sid)]
		return false
	})
	slices.SortFunc(rows, func(a, b *SessionEntry) int { return cmp.Compare(b.Seen, a.Seen) })
	return rows, current
}

// End signs one browser out.
func (s *SessionStore) End(sid string) error {
	return s.change(func(live map[string]*SessionEntry) bool {
		_, known := live[Hash(sid)]
		delete(live, Hash(sid))
		return known
	})
}

// EndOthers signs out every browser but this one.
func (s *SessionStore) EndOthers(sid string) error {
	return s.change(func(live map[string]*SessionEntry) bool {
		maps.DeleteFunc(live, func(k string, _ *SessionEntry) bool { return k != Hash(sid) })
		return true
	})
}

// EndAll signs out every browser, and is how many there were.
func (s *SessionStore) EndAll() (n int, err error) {
	err = s.change(func(live map[string]*SessionEntry) bool {
		n = len(live)
		clear(live)
		return true
	})
	return n, err
}
