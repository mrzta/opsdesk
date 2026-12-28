package clientmeta

import (
	"maps"
	"strings"
)

// Load is what is saved about every device, by name.
func (s *Store) Load() map[string]map[string]any {
	var doc docFile
	_ = s.lock.With(func() error {
		doc = s.readDocLocked()
		return nil
	})
	return doc.Clients
}

// Update reads, changes and rewrites the file in one step.
func (s *Store) Update(change func(clients map[string]map[string]any)) error {
	return s.lock.With(func() error {
		doc := s.readDocLocked()
		change(doc.Clients)
		return s.writeDocLocked(doc)
	})
}

func (s *Store) set(name string, change func(entry map[string]any)) error {
	return s.Update(func(clients map[string]map[string]any) {
		entry := maps.Clone(clients[name])
		if entry == nil {
			entry = map[string]any{}
		}
		change(entry)
		entry["updated"] = s.nowUnix()
		clients[name] = entry
	})
}

// SetPlace names the public address a device connects from; an empty name removes it.
func (s *Store) SetPlace(host, place string) error {
	return s.lock.With(func() error {
		doc := s.readDocLocked()
		if strings.TrimSpace(place) != "" {
			doc.Places[host] = Cut(CleanText(place), 40)
		} else {
			delete(doc.Places, host)
		}
		return s.writeDocLocked(doc)
	})
}

// SetTunnel keeps which traffic a device sends here. Best effort: the device itself decides.
func (s *Store) SetTunnel(name, tunnel, source, pubkey string) {
	_ = s.set(name, func(e map[string]any) {
		e["tunnel"], e["source"] = tunnel, source
		if old, _ := e["pubkey"].(string); pubkey == "" {
			pubkey = old
		}
		e["pubkey"] = pubkey
	})
}

func (s *Store) SetType(name, kind string) error {
	return s.set(name, func(e map[string]any) { e["type"], e["type_source"] = kind, "set" })
}

func (s *Store) SetDetails(name, note, owner string) error {
	return s.set(name, func(e map[string]any) { e["note"], e["owner"] = CleanText(note), CleanText(owner) })
}

func (s *Store) SetDisplayName(name, display string) error {
	return s.set(name, func(e map[string]any) {
		if label := CleanText(display); label != "" && label != name {
			e["display_name"] = label
		} else {
			delete(e, "display_name")
		}
	})
}

// SetExpiry sets when a device ends (0: never), and clears that it has ended.
func (s *Store) SetExpiry(name string, at int64) error {
	return s.set(name, func(e map[string]any) { e["expires_at"], e["expired_at"] = at, int64(0) })
}

func (s *Store) SetUsageCap(name string, bytes int64) error {
	return s.set(name, func(e map[string]any) { e["monthly_cap_bytes"] = bytes })
}

// MarkExpired notes that a device was switched off at its end.
func (s *Store) MarkExpired(name string) {
	_ = s.set(name, func(e map[string]any) { e["expired_at"] = s.nowUnix() })
}

func (s *Store) Forget(name string) {
	_ = s.Update(func(clients map[string]map[string]any) { delete(clients, name) })
}

// Cut is the first n characters of text.
func Cut(text string, n int) string {
	if r := []rune(text); len(r) > n {
		return string(r[:n])
	}
	return text
}
