package clientmeta

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/jsonstate"
)

// GuessTunnel matches opsdesk/services/clientmeta.py:guess_tunnel.
func GuessTunnel(summary []string, info map[string]any) string {
	splitAllowed, _ := info["split_allowed"].(string)
	want := "allowedips=" + strings.ToLower(strings.ReplaceAll(splitAllowed, " ", ""))
	for _, line := range summary {
		if strings.ToLower(strings.ReplaceAll(line, " ", "")) == want {
			return "split"
		}
	}
	return "full"
}

// ClientRef identifies a WireGuard client from snapshot.
type ClientRef struct {
	Name   string
	PubKey string
}

// Store manages clients.json under a cross-process SharedLock, matching ClientMeta.
type Store struct {
	Path   string
	Helper helper.Client
	Now    func() int64
	lock   jsonstate.SharedLock

	mu         sync.Mutex
	unreadable map[string]bool // profiles that are not tried again at every poll
}

// NewStore returns a Store backed by path.
func NewStore(path string, hc helper.Client) *Store {
	return &Store{
		Path:   path,
		Helper: hc,
		lock:   jsonstate.SharedLock{Path: path + ".lock"},
	}
}

func (s *Store) nowUnix() int64 {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().Unix()
}

type docFile struct {
	Version int                       `json:"version"`
	Clients map[string]map[string]any `json:"clients"`
	Places  map[string]any            `json:"places"`
}

func (s *Store) readDocLocked() docFile {
	raw := map[string]any{}
	_, _ = jsonstate.ReadJSON(s.Path, &raw)
	doc := docFile{
		Version: 1,
		Clients: map[string]map[string]any{},
		Places:  map[string]any{},
	}
	if v, ok := raw["clients"].(map[string]any); ok {
		for k, val := range v {
			if m, ok := val.(map[string]any); ok {
				doc.Clients[k] = m
			}
		}
		if pm, ok := raw["places"].(map[string]any); ok {
			doc.Places = pm
		}
	}
	return doc
}

func (s *Store) writeDocLocked(doc docFile) error {
	return jsonstate.WriteJSON(s.Path, doc)
}

// LoadPlaces returns non-empty host -> place name mappings from clients.json.
func (s *Store) LoadPlaces() map[string]string {
	out := map[string]string{}
	_ = s.lock.With(func() error {
		doc := s.readDocLocked()
		for k, v := range doc.Places {
			if str, ok := v.(string); ok {
				if trimmed := strings.TrimSpace(str); trimmed != "" {
					out[k] = trimmed
				}
			}
		}
		return nil
	})
	return out
}

// TunnelsFor mirrors ClientMeta.tunnels_for: backfills missing tunnel/type/pubkey
// entries under clients.json.lock, calling helper "info" and "conf <name>" as needed.
func (s *Store) TunnelsFor(ctx context.Context, clients []ClientRef, backfillTunnels bool) (map[string]map[string]any, map[string]string) {
	var doc docFile
	_ = s.lock.With(func() error {
		doc = s.readDocLocked()
		return nil
	})
	meta := doc.Clients
	places := map[string]string{}
	for k, v := range doc.Places {
		if str, ok := v.(string); ok {
			if trimmed := strings.TrimSpace(str); trimmed != "" {
				places[k] = trimmed
			}
		}
	}

	present := make(map[string]string, len(clients))
	var missing []string
	for _, c := range clients {
		present[c.Name] = c.PubKey
		entry, exists := meta[c.Name]
		tunnel, _ := entry["tunnel"].(string)
		pk, _ := entry["pubkey"].(string)
		s.mu.Lock()
		skip := s.unreadable[c.Name]
		s.mu.Unlock()
		if !skip && (!exists || tunnel == "" || (pk != "" && pk != c.PubKey)) {
			missing = append(missing, c.Name)
		}
	}

	guesses := map[string]string{}
	if len(missing) > 0 && backfillTunnels && s.Helper != nil {
		var info map[string]any
		if err := s.Helper.JSON(ctx, &info, "info"); err == nil && len(info) > 0 {
			for _, name := range missing {
				rawConf, err := s.Helper.Call(ctx, []string{"conf", name}, nil)
				if err != nil {
					s.mu.Lock()
					if s.unreadable == nil {
						s.unreadable = map[string]bool{}
					}
					s.unreadable[name] = true
					s.mu.Unlock()
					continue
				}
				guesses[name] = GuessTunnel(RoutingLines(string(rawConf)), info)
			}
		}
	}

	var stale []string
	for n := range meta {
		if _, ok := present[n]; !ok {
			stale = append(stale, n)
		}
	}
	var unkeyed []string
	for n := range present {
		if entry, ok := meta[n]; ok {
			if pk, _ := entry["pubkey"].(string); pk == "" {
				unkeyed = append(unkeyed, n)
			}
		}
	}
	types := map[string]string{}
	for n, pk := range present {
		entry, exists := meta[n]
		kind, _ := entry["type"].(string)
		epk, _ := entry["pubkey"].(string)
		if !exists || kind == "" || (epk != "" && epk != pk) {
			types[n] = GuessType(n)
		}
	}

	if len(guesses) > 0 || len(stale) > 0 || len(unkeyed) > 0 || len(types) > 0 {
		stamp := s.nowUnix()
		_ = s.lock.With(func() error {
			doc = s.readDocLocked()
			m := doc.Clients
			for _, n := range stale {
				delete(m, n)
			}
			for n, tunnel := range guesses {
				old, ok := m[n]
				epk, _ := old["pubkey"].(string)
				if ok && (epk == "" || epk == present[n]) {
					old["tunnel"] = tunnel
					old["source"] = "guessed"
					old["pubkey"] = present[n]
					old["updated"] = stamp
					m[n] = old
				} else {
					m[n] = map[string]any{
						"tunnel":  tunnel,
						"source":  "guessed",
						"pubkey":  present[n],
						"updated": stamp,
					}
				}
			}
			for n, kind := range types {
				entry := m[n]
				if entry == nil {
					entry = map[string]any{}
					m[n] = entry
				}
				if t, _ := entry["type"].(string); t == "" {
					entry["type"] = kind
					entry["type_source"] = "guessed"
					entry["updated"] = stamp
				}
				if pk, _ := entry["pubkey"].(string); pk == "" {
					entry["pubkey"] = present[n]
				}
			}
			for _, n := range unkeyed {
				if entry, ok := m[n]; ok {
					entry["pubkey"] = present[n]
				}
			}
			meta = m
			return s.writeDocLocked(doc)
		})
	}

	out := make(map[string]map[string]any, len(present))
	for n := range present {
		if entry, ok := meta[n]; ok {
			out[n] = entry
		}
	}
	return out, places
}
