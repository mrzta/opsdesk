package auth

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
)

var errNoAccount = errors.New("no admin account")

func passkeyRows(admin map[string]any) []map[string]any {
	list, _ := admin["passkeys"].([]any)
	var out []map[string]any
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// Passkeys are the saved ones made for the address party, or all of them when that is empty.
func (s *AccountStore) Passkeys(party string) []map[string]any {
	admin, _ := s.Load(false)
	return slices.DeleteFunc(passkeyRows(admin), func(p map[string]any) bool { return party != "" && p["rp"] != party })
}

func (s *AccountStore) change(change func(admin map[string]any) error) error {
	return s.lock.With(func() error {
		admin, err := s.Load(true)
		if err != nil {
			return err
		}
		if admin == nil {
			return errNoAccount
		}
		return change(admin)
	})
}

// PasskeyUser is the random id passkeys know the account by, made on first use.
func (s *AccountStore) PasskeyUser() (id []byte, err error) {
	err = s.change(func(admin map[string]any) error {
		if saved, _ := admin["passkey_user"].(string); saved != "" {
			id, err = hex.DecodeString(saved)
			return err
		}
		id = make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			return err
		}
		admin["passkey_user"] = hex.EncodeToString(id)
		return s.writeLocked(admin)
	})
	return id, err
}

// AddPasskey saves a new one. Those made for an earlier address make room for it.
func (s *AccountStore) AddPasskey(entry map[string]any) error {
	return s.change(func(admin map[string]any) error {
		rows, here := passkeyRows(admin), 0
		for _, p := range rows {
			if p["id"] == entry["id"] {
				return errors.New("That passkey is already added.")
			}
			if p["rp"] == entry["rp"] {
				here++
			}
		}
		if here >= MaxPasskeys {
			return fmt.Errorf("At most %d passkeys. Remove one first.", MaxPasskeys)
		}
		for len(rows) >= MaxPasskeys {
			i := slices.IndexFunc(rows, func(p map[string]any) bool { return p["rp"] != entry["rp"] })
			rows = slices.Delete(rows, i, i+1)
		}
		admin["passkeys"] = append(rows, entry)
		return s.writeLocked(admin)
	})
}

// UsePasskey runs check and saves the new counter in one step, so that a counter is accepted once.
// It is false when there is no such passkey.
func (s *AccountStore) UsePasskey(id, party string, now int64, check func(p map[string]any) (int64, error)) (found bool, err error) {
	err = s.change(func(admin map[string]any) error {
		for _, p := range passkeyRows(admin) {
			if p["id"] != id || p["rp"] != party {
				continue
			}
			found = true
			count, err := check(p)
			if err != nil {
				return err
			}
			p["count"], p["last_used"] = count, now
			return s.writeLocked(admin)
		}
		return nil
	})
	if errors.Is(err, errNoAccount) {
		err = nil
	}
	return found, err
}

// RemovePasskey removes one, and is what it was; nil when there is none.
func (s *AccountStore) RemovePasskey(id string) (gone map[string]any, err error) {
	err = s.change(func(admin map[string]any) error {
		rows := passkeyRows(admin)
		i := slices.IndexFunc(rows, func(p map[string]any) bool { return p["id"] == id })
		if i < 0 {
			return nil
		}
		gone = rows[i]
		admin["passkeys"] = slices.Delete(rows, i, i+1)
		return s.writeLocked(admin)
	})
	if errors.Is(err, errNoAccount) {
		err = nil
	}
	return gone, err
}
