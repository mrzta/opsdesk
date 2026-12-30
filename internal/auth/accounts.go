package auth

import (
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mrzta/opsdesk/internal/jsonstate"
	"github.com/mrzta/opsdesk/internal/secretbox"
)

const (
	MinPassword     = 10
	MaxPasskeys     = 10
	RecoveryCount   = 8
	setupFor        = 900 // seconds to finish setting up two-factor sign-in
	recoveryLetters = "abcdefghjkmnpqrstuvwxyz23456789"
	totpPurpose     = "admin.totp"
)

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,32}$`)

// AccountStore keeps the one admin account in admin.json. What it does not know in there stays as it is.
type AccountStore struct {
	path string
	lock jsonstate.SharedLock
}

func NewAccountStore(path string) *AccountStore {
	return &AccountStore{path: path, lock: jsonstate.SharedLock{Path: path + ".lock"}}
}

// Load is the account, or nil when there is none yet. Its secret for two-factor codes stays sealed.
func (s *AccountStore) Load() (map[string]any, error) {
	var admin map[string]any
	_, err := jsonstate.ReadJSON(s.path, &admin)
	return admin, err
}

// change hands over the account and saves it when that says so. Without an account nothing happens.
func (s *AccountStore) change(do func(admin map[string]any) (save bool, err error)) error {
	return s.lock.With(func() error {
		admin, err := s.Load()
		if err != nil || admin == nil {
			return err
		}
		if save, err := do(admin); err != nil || !save {
			return err
		}
		return jsonstate.WriteJSON(s.path, admin)
	})
}

func part(admin map[string]any, key string) map[string]any {
	m, _ := admin[key].(map[string]any)
	return m
}

func (s *AccountStore) seal(secret string) (string, error) {
	return secretbox.Seal(secret, totpPurpose, filepath.Dir(s.path))
}

func (s *AccountStore) unseal(part map[string]any) string {
	secret, _ := part["secret"].(string)
	return secretbox.UnsealOrBlank(secret, totpPurpose, filepath.Dir(s.path))
}

// Seal encrypts a secret that is still in plain text (from a restored backup).
func (s *AccountStore) Seal() error {
	return s.change(func(admin map[string]any) (save bool, err error) {
		for _, key := range []string{"totp", "totp_pending"} {
			p := part(admin, key)
			if secret, _ := p["secret"].(string); secret != "" && !secretbox.IsSealed(secret) {
				if p["secret"], err = s.seal(secret); err != nil {
					return false, err
				}
				save = true
			}
		}
		return save, nil
	})
}

// Fingerprint changes with the password, which so ends every session.
func Fingerprint(admin map[string]any) string {
	hash, _ := admin["hash"].(string)
	return Hash(hash)[:16]
}

func (s *AccountStore) setPassword(user, password string, first bool) error {
	if !usernameRe.MatchString(user) {
		return errors.New("invalid username")
	}
	if len(password) < MinPassword {
		return fmt.Errorf("password must be at least %d characters", MinPassword)
	}
	return s.lock.With(func() error {
		admin, err := s.Load()
		if err != nil {
			return err
		}
		if first && admin != nil {
			return errors.New("The account has already been created.")
		}
		if admin == nil || admin["user"] != user { // somebody else's second factor and passkeys do not stay
			admin = map[string]any{"user": user}
		}
		admin["hash"] = hashPassword(password)
		return jsonstate.WriteJSON(s.path, admin)
	})
}

// SetPassword sets the password of the account. Another name replaces it.
func (s *AccountStore) SetPassword(user, password string) error {
	return s.setPassword(user, password, false)
}

// CreateAccount makes the first account; of two at the same time only one gets it.
func (s *AccountStore) CreateAccount(user, password string) error {
	return s.setPassword(user, password, true)
}

// HasTOTP is whether signing in takes a second factor, for the account that the password was checked with: read once
// more, a file that cannot be opened for a moment would be one without it.
func HasTOTP(admin map[string]any) bool { return len(part(admin, "totp")) > 0 }

// TOTPEnabled is the same for what has to be on, and to show. It is false when the account cannot be read.
func (s *AccountStore) TOTPEnabled() bool {
	admin, _ := s.Load()
	return HasTOTP(admin)
}

// RecoveryLeft is how many recovery codes are not used yet.
func (s *AccountStore) RecoveryLeft() int {
	admin, _ := s.Load()
	codes, _ := part(admin, "totp")["recovery"].([]any)
	return len(codes)
}

// BeginTOTP starts setting up two-factor sign-in, and is the secret for the authenticator app.
func (s *AccountStore) BeginTOTP() (secret string, err error) {
	err = s.change(func(admin map[string]any) (bool, error) {
		if len(part(admin, "totp")) > 0 {
			return false, errors.New("two-factor sign-in is already on")
		}
		secret = b32.EncodeToString(randomBytes(20))
		sealed, err := s.seal(secret)
		admin["totp_pending"] = map[string]any{"secret": sealed, "at": seconds()}
		return true, err
	})
	return secret, err
}

// pending is the secret of a set-up that is not finished yet, or "".
func (s *AccountStore) pending(admin map[string]any) string {
	p := part(admin, "totp_pending")
	if at, _ := p["at"].(float64); seconds()-at >= setupFor {
		return ""
	}
	return s.unseal(p)
}

// PendingTOTP is whether such a set-up waits for its first code.
func (s *AccountStore) PendingTOTP() bool {
	admin, _ := s.Load()
	return s.pending(admin) != ""
}

// newCodes are the recovery codes to show once, and what to save of them.
func newCodes() (codes, hashes []string) {
	for range RecoveryCount {
		letters := randomBytes(16)
		for i, b := range letters {
			letters[i] = recoveryLetters[int(b)%len(recoveryLetters)]
		}
		code := string(letters)
		codes = append(codes, strings.Join([]string{code[:4], code[4:8], code[8:12], code[12:]}, "-"))
		hashes = append(hashes, Hash(code))
	}
	return codes, hashes
}

// ConfirmTOTP turns two-factor sign-in on with a first code, and is the recovery codes; nil when it is wrong.
func (s *AccountStore) ConfirmTOTP(code string) (codes []string, err error) {
	err = s.change(func(admin map[string]any) (bool, error) {
		secret := s.pending(admin)
		step, ok := matchTOTP(secret, gaps.ReplaceAllString(code, ""), -1)
		if secret == "" || !ok || len(part(admin, "totp")) > 0 {
			return false, nil
		}
		var hashes []string
		codes, hashes = newCodes()
		admin["totp"] = map[string]any{"secret": part(admin, "totp_pending")["secret"], "last_step": step, "recovery": hashes}
		delete(admin, "totp_pending")
		return true, nil
	})
	return codes, err
}

// RegenerateRecovery replaces the recovery codes; nil when two-factor sign-in is off.
func (s *AccountStore) RegenerateRecovery() (codes []string, err error) {
	err = s.change(func(admin map[string]any) (bool, error) {
		t := part(admin, "totp")
		if len(t) == 0 {
			return false, nil
		}
		codes, t["recovery"] = newCodes()
		return true, nil
	})
	return codes, err
}

// DisableTOTP turns two-factor sign-in off, and is whether it was on.
func (s *AccountStore) DisableTOTP() (had bool, err error) {
	err = s.change(func(admin map[string]any) (bool, error) {
		had = len(part(admin, "totp")) > 0
		delete(admin, "totp")
		delete(admin, "totp_pending")
		return true, nil
	})
	return had, err
}

// CancelPendingTOTP drops a set-up that is not finished. It leaves two-factor sign-in alone when that is on.
func (s *AccountStore) CancelPendingTOTP() (had, on bool, err error) {
	err = s.change(func(admin map[string]any) (bool, error) {
		if on = len(part(admin, "totp")) > 0; !on {
			_, had = admin["totp_pending"]
			delete(admin, "totp_pending")
		}
		return had, nil
	})
	return had, on, err
}

// useSecondFactor takes a code of the authenticator app ("totp") or a recovery code ("recovery"), each once.
func (s *AccountStore) useSecondFactor(code string) (how string) {
	code = gaps.ReplaceAllString(code, "")
	err := s.change(func(admin map[string]any) (bool, error) {
		t := part(admin, "totp")
		if len(t) == 0 {
			return false, nil
		}
		if sixDigits.MatchString(code) {
			used, known := t["last_step"].(float64)
			if !known {
				used = -1
			}
			if step, ok := matchTOTP(s.unseal(t), code, int64(used)); ok {
				t["last_step"], how = step, "totp"
			}
			return how != "", nil
		}
		given, left := Hash(strings.ToLower(code)), []any{}
		codes, _ := t["recovery"].([]any)
		for _, saved := range codes {
			if hash, _ := saved.(string); Same(hash, given) {
				how = "recovery"
			} else {
				left = append(left, saved)
			}
		}
		t["recovery"] = left
		return how != "", nil
	})
	if err != nil { // a code that cannot be marked as used is not good
		return ""
	}
	return how
}

// Passkeys, each with the address it was made for ("rp").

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
	admin, _ := s.Load()
	return slices.DeleteFunc(passkeyRows(admin), func(p map[string]any) bool { return party != "" && p["rp"] != party })
}

// PasskeyUser is the random id passkeys know the account by, made on first use.
func (s *AccountStore) PasskeyUser() (id []byte, err error) {
	err = s.change(func(admin map[string]any) (save bool, err error) {
		if saved, _ := admin["passkey_user"].(string); saved != "" {
			id, err = hex.DecodeString(saved)
			return false, err
		}
		id = randomBytes(16)
		admin["passkey_user"] = hex.EncodeToString(id)
		return true, nil
	})
	return id, err
}

// AddPasskey saves a new one. Those made for an earlier address make room for it.
func (s *AccountStore) AddPasskey(entry map[string]any) error {
	return s.change(func(admin map[string]any) (bool, error) {
		rows := passkeyRows(admin)
		if slices.ContainsFunc(rows, func(p map[string]any) bool { return p["id"] == entry["id"] }) {
			return false, errors.New("That passkey is already added.")
		}
		for len(rows) >= MaxPasskeys {
			i := slices.IndexFunc(rows, func(p map[string]any) bool { return p["rp"] != entry["rp"] })
			if i < 0 {
				return false, fmt.Errorf("At most %d passkeys. Remove one first.", MaxPasskeys)
			}
			rows = slices.Delete(rows, i, i+1)
		}
		admin["passkeys"] = append(rows, entry)
		return true, nil
	})
}

// UsePasskey runs check and saves the new counter in one step, so that a counter is accepted once.
// It is false when there is no such passkey.
func (s *AccountStore) UsePasskey(id, party string, check func(p map[string]any) (int64, error)) (found bool, err error) {
	err = s.change(func(admin map[string]any) (bool, error) {
		for _, p := range passkeyRows(admin) {
			if p["id"] == id && p["rp"] == party {
				found = true
				count, err := check(p)
				p["count"], p["last_used"] = count, time.Now().Unix()
				return true, err
			}
		}
		return false, nil
	})
	return found, err
}

// RemovePasskeys removes one, or all of them without an id, and is what went.
func (s *AccountStore) RemovePasskeys(id string) (gone []map[string]any, err error) {
	err = s.change(func(admin map[string]any) (bool, error) {
		left := []map[string]any{}
		for _, p := range passkeyRows(admin) {
			if id == "" || p["id"] == id {
				gone = append(gone, p)
			} else {
				left = append(left, p)
			}
		}
		admin["passkeys"] = left
		return len(gone) > 0, nil
	})
	return gone, err
}

// AuthService decides who gets in.
type AuthService struct {
	Accounts *AccountStore
	Sessions *SessionStore
	Limiter  *RateLimiter // by address
	account  *RateLimiter // of two-factor codes, wherever they come from
	Enabled  bool         // password sign-in
	checks   chan struct{}
	waiting  atomic.Int32 // for a check, or in one
}

const mostWaiting = 8 // the last of them waits for about a second

func NewAuthService(accounts *AccountStore, sessions *SessionStore, enabled bool) *AuthService {
	return &AuthService{
		Accounts: accounts, Sessions: sessions, Limiter: NewRateLimiter(5), account: NewRateLimiter(10), Enabled: enabled,
		checks: make(chan struct{}, 2), // each takes 64 MB
	}
}

// CheckCredentials is whether this is the account's name and password. A wrong name takes as long as a wrong password.
// busy: too many wait for theirs already, so this one was not checked.
func (a *AuthService) CheckCredentials(admin map[string]any, user, password string) (right, busy bool) {
	defer a.waiting.Add(-1)
	if a.waiting.Add(1) > mostWaiting {
		return false, true
	}
	a.checks <- struct{}{}
	defer func() { <-a.checks }()
	name, _ := admin["user"].(string)
	hash, _ := admin["hash"].(string)
	right = rightPassword(hash, password)
	return Same(name, user) && right, false
}

// SecondFactor uses up a code: how it was right ("totp" or "recovery"), or "" and maybe for how many seconds to wait.
// first is that of RateLimiter.Try.
func (a *AuthService) SecondFactor(ip, code string) (how string, wait int, first bool) {
	const account = "account"
	key := "totp:" + ip
	if wait, first = a.Limiter.Try(key); wait > 0 {
		return "", wait, first
	}
	if wait, first = a.account.Try(account); wait > 0 {
		a.Limiter.Undo(key)
		return "", wait, first
	}
	if how = a.Accounts.useSecondFactor(code); how != "" {
		a.Limiter.Reset(key)
		a.account.Reset(account)
	}
	return how, 0, false
}

// IsLoggedIn is whether a cookie's session is one of the account as it is now, and goes on.
func (a *AuthService) IsLoggedIn(sd SessionData, ip string) bool {
	if !a.Enabled {
		return true
	}
	admin, _ := a.Accounts.Load()
	name, _ := admin["user"].(string)
	return admin != nil && sd.User == name && sd.FP == Fingerprint(admin) && a.Sessions.CheckAndTouch(sd.SID, ip)
}
