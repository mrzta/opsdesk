package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"

	"github.com/mrzta/opsdesk/internal/jsonstate"
	"github.com/mrzta/opsdesk/internal/secretbox"
)

const (
	MinPassword     = 10
	MaxPasskeys     = 10
	ConfirmSecs     = 600
	RecoveryCount   = 8
	PendingTOTPTTL  = 900
	recoveryAlpha   = "abcdefghjkmnpqrstuvwxyz23456789"
	argon2Time      = uint32(3)
	argon2MemoryKiB = uint32(65536)
	argon2Threads   = uint8(4)
	argon2KeyLen    = uint32(32)
	argon2SaltLen   = 16
	totpPurpose     = "admin.totp"
)

var (
	UsernameRe      = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,32}$`)
	totpSixDigitsRe = regexp.MustCompile(`^[0-9]{6}$`)
	stripWSOrDashRe = regexp.MustCompile(`[\s-]+`)
)

// PasswordHasher abstracts password hashing and verification (Argon2id in prod).
type PasswordHasher interface {
	Hash(password string) (string, error)
	Verify(encoded, password string) bool
}

// Argon2Hasher uses argon2-cffi default parameters (Argon2id, v=19, m=65536, t=3, p=4, hashLen=32, saltLen=16).
type Argon2Hasher struct {
	Time    uint32
	Memory  uint32
	Threads uint8
	KeyLen  uint32
	SaltLen int
}

// DefaultArgon2Hasher returns a hasher matching argon2.PasswordHasher() defaults.
func DefaultArgon2Hasher() Argon2Hasher {
	return Argon2Hasher{
		Time:    argon2Time,
		Memory:  argon2MemoryKiB,
		Threads: argon2Threads,
		KeyLen:  argon2KeyLen,
		SaltLen: argon2SaltLen,
	}
}

func (h Argon2Hasher) Hash(password string) (string, error) {
	t := h.Time
	if t == 0 {
		t = argon2Time
	}
	m := h.Memory
	if m == 0 {
		m = argon2MemoryKiB
	}
	p := h.Threads
	if p == 0 {
		p = argon2Threads
	}
	k := h.KeyLen
	if k == 0 {
		k = argon2KeyLen
	}
	sl := h.SaltLen
	if sl <= 0 {
		sl = argon2SaltLen
	}
	salt := make([]byte, sl)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := argon2.IDKey([]byte(password), salt, t, m, p, k)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, m, t, p, enc.EncodeToString(salt), enc.EncodeToString(sum)), nil
}

func (h Argon2Hasher) Verify(encoded, password string) bool {
	return VerifyArgon2id(encoded, password)
}

// VerifyArgon2id verifies a PHC-formatted $argon2id$ hash in constant time.
func VerifyArgon2id(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false
	}
	if !strings.HasPrefix(parts[2], "v=") {
		return false
	}
	ver, err := strconv.Atoi(strings.TrimPrefix(parts[2], "v="))
	if err != nil || ver != argon2.Version {
		return false
	}
	var m, t uint32
	var p uint8
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			return false
		}
		switch pair[0] {
		case "m":
			v, err := strconv.ParseUint(pair[1], 10, 32)
			if err != nil {
				return false
			}
			m = uint32(v)
		case "t":
			v, err := strconv.ParseUint(pair[1], 10, 32)
			if err != nil {
				return false
			}
			t = uint32(v)
		case "p":
			v, err := strconv.ParseUint(pair[1], 10, 8)
			if err != nil {
				return false
			}
			p = uint8(v)
		default:
			return false
		}
	}
	if m == 0 || t == 0 || p == 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// TOTPUri returns the otpauth:// provisioning URI matching opsdesk/services/auth.py:totp_uri.
func TOTPUri(secret, account, issuer string) string {
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=%d",
		url.PathEscape(issuer),
		url.PathEscape(account),
		secret,
		url.QueryEscape(issuer),
		TOTPStep,
	)
}

// NewRecoveryCodes generates RecoveryCount one-time recovery codes (xxxx-xxxx-xxxx-xxxx).
func NewRecoveryCodes() ([]string, error) {
	codes := make([]string, RecoveryCount)
	buf := make([]byte, 16)
	for i := 0; i < RecoveryCount; i++ {
		raw := make([]byte, 16)
		for j := 0; j < 16; j++ {
			if _, err := rand.Read(buf[j : j+1]); err != nil {
				return nil, err
			}
			raw[j] = recoveryAlpha[int(buf[j])%len(recoveryAlpha)]
		}
		codes[i] = fmt.Sprintf("%s-%s-%s-%s", raw[0:4], raw[4:8], raw[8:12], raw[12:16])
	}
	return codes, nil
}

// RecoveryHash returns SHA-256 hex digest of the normalised recovery code.
func RecoveryHash(code string) string {
	norm := strings.ToLower(stripWSOrDashRe.ReplaceAllString(code, ""))
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

// LooksLikeTOTP matches opsdesk/services/auth.py:looks_like_totp.
func LooksLikeTOTP(code string) bool {
	return totpSixDigitsRe.MatchString(stripWSOrDashRe.ReplaceAllString(code, ""))
}

// AccountStore manages the single admin account in admin.json, preserving
// unknown keys (including passkeys and passkey_user).
type AccountStore struct {
	Path   string
	Hasher PasswordHasher
	lock   *jsonstate.SharedLock
}

// NewAccountStore creates an AccountStore at path using DefaultArgon2Hasher.
func NewAccountStore(path string) *AccountStore {
	return &AccountStore{
		Path:   path,
		Hasher: DefaultArgon2Hasher(),
		lock:   &jsonstate.SharedLock{Path: path + ".lock"},
	}
}

func (s *AccountStore) hasher() PasswordHasher {
	if s.Hasher != nil {
		return s.Hasher
	}
	return DefaultArgon2Hasher()
}

func (s *AccountStore) cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if sub, ok := v.(map[string]any); ok {
			out[k] = s.cloneMap(sub)
		} else {
			out[k] = v
		}
	}
	return out
}

func (s *AccountStore) convertTwoFactor(admin map[string]any, unseal bool) (map[string]any, error) {
	if admin == nil {
		return nil, nil
	}
	stateDir := filepath.Dir(s.Path)
	out := s.cloneMap(admin)
	for _, key := range []string{"totp", "totp_pending"} {
		sub, ok := out[key].(map[string]any)
		if !ok || sub == nil {
			continue
		}
		sec, _ := sub["secret"].(string)
		if sec == "" {
			continue
		}
		if unseal {
			sub["secret"] = secretbox.UnsealOrBlank(sec, totpPurpose, stateDir)
		} else {
			sealed, err := secretbox.Seal(sec, totpPurpose, stateDir)
			if err != nil {
				return nil, err
			}
			sub["secret"] = sealed
		}
	}
	return out, nil
}

func (s *AccountStore) readRaw() (map[string]any, error) {
	data, err := os.ReadFile(s.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var admin map[string]any
	if err := json.Unmarshal(data, &admin); err != nil {
		return nil, err
	}
	return admin, nil
}

func (s *AccountStore) writeLocked(data map[string]any) error {
	sealed, err := s.convertTwoFactor(data, false)
	if err != nil {
		return err
	}
	return jsonstate.WriteJSON(s.Path, sealed)
}

// Load reads admin.json; if unseal is true, TOTP secrets are decrypted.
// Returns (nil, nil) if the file does not exist.
func (s *AccountStore) Load(unseal bool) (map[string]any, error) {
	admin, err := s.readRaw()
	if err != nil || admin == nil {
		return nil, err
	}
	if !unseal {
		return admin, nil
	}
	return s.convertTwoFactor(admin, true)
}

// Seal encrypts any plaintext TOTP secret in admin.json in place.
func (s *AccountStore) Seal() (bool, error) {
	var changed bool
	err := s.lock.With(func() error {
		raw, err := s.readRaw()
		if err != nil || raw == nil {
			return err
		}
		for _, key := range []string{"totp", "totp_pending"} {
			if sub, ok := raw[key].(map[string]any); ok {
				if sec, _ := sub["secret"].(string); sec != "" && !secretbox.IsSealed(sec) {
					changed = true
				}
			}
		}
		if !changed {
			return nil
		}
		return s.writeLocked(raw)
	})
	return changed, err
}

// Fingerprint returns the first 16 hex chars of SHA-256(admin["hash"]).
func Fingerprint(admin map[string]any) string {
	h, _ := admin["hash"].(string)
	sum := sha256.Sum256([]byte(h))
	return hex.EncodeToString(sum[:])[:16]
}

// SetPassword creates or updates the admin password, preserving 2FA/passkeys/scheme for the same user.
func (s *AccountStore) SetPassword(user, password string) error {
	if !UsernameRe.MatchString(user) {
		return errors.New("invalid username")
	}
	if len(password) < MinPassword {
		return fmt.Errorf("password must be at least %d characters", MinPassword)
	}
	return s.lock.With(func() error {
		admin, err := s.Load(true)
		if err != nil {
			return err
		}
		hash, err := s.hasher().Hash(password)
		if err != nil {
			return err
		}
		data := map[string]any{
			"user": user,
			"hash": hash,
		}
		if admin != nil {
			if existingUser, _ := admin["user"].(string); existingUser == user {
				for _, key := range []string{"totp", "totp_pending", "passkeys", "passkey_user", "scheme"} {
					if v, ok := admin[key]; ok {
						data[key] = v
					}
				}
			}
		}
		return s.writeLocked(data)
	})
}

// CreateAccount creates the first admin account atomically under the account lock.
func (s *AccountStore) CreateAccount(user, password string) error {
	if !UsernameRe.MatchString(user) {
		return errors.New("invalid username")
	}
	if len(password) < MinPassword {
		return fmt.Errorf("password must be at least %d characters", MinPassword)
	}
	return s.lock.With(func() error {
		admin, err := s.readRaw()
		if err != nil {
			return err
		}
		if admin != nil {
			return errors.New("The account has already been created.")
		}
		hash, err := s.hasher().Hash(password)
		if err != nil {
			return err
		}
		return s.writeLocked(map[string]any{
			"user": user,
			"hash": hash,
		})
	})
}

// TOTPEnabled reports whether active two-factor authentication is configured.
func (s *AccountStore) TOTPEnabled() bool {
	admin, err := s.Load(false)
	if err != nil || admin == nil {
		return false
	}
	t, ok := admin["totp"].(map[string]any)
	return ok && len(t) > 0
}

// RecoveryLeft returns how many unused recovery codes remain.
func (s *AccountStore) RecoveryLeft() int {
	admin, err := s.Load(false)
	if err != nil || admin == nil {
		return 0
	}
	t, ok := admin["totp"].(map[string]any)
	if !ok {
		return 0
	}
	rec, ok := t["recovery"].([]any)
	if !ok {
		return 0
	}
	return len(rec)
}

// BeginTOTP starts a 15-minute pending TOTP enrolment and returns the plaintext secret.
func (s *AccountStore) BeginTOTP(now float64) (string, error) {
	var secret string
	err := s.lock.With(func() error {
		admin, err := s.Load(true)
		if err != nil {
			return err
		}
		if admin == nil {
			return errors.New("no admin account")
		}
		if t, ok := admin["totp"].(map[string]any); ok && len(t) > 0 {
			return errors.New("two-factor sign-in is already on")
		}
		secret, err = NewTOTPSecret()
		if err != nil {
			return err
		}
		admin["totp_pending"] = map[string]any{
			"secret": secret,
			"at":     now,
		}
		return s.writeLocked(admin)
	})
	return secret, err
}

// PendingTOTP returns the pending TOTP secret if still within the 15-minute window.
func (s *AccountStore) PendingTOTP(now float64) string {
	admin, err := s.Load(true)
	if err != nil || admin == nil {
		return ""
	}
	return pendingTOTPFromMap(admin, now)
}

func pendingTOTPFromMap(admin map[string]any, now float64) string {
	p, ok := admin["totp_pending"].(map[string]any)
	if !ok || p == nil {
		return ""
	}
	at, _ := asFloat64(p["at"])
	if now-at >= PendingTOTPTTL {
		return ""
	}
	sec, _ := p["secret"].(string)
	return sec
}

// ConfirmTOTP verifies the first code of a pending enrolment, enables 2FA, and returns
// the plaintext one-time recovery codes (shown once).
func (s *AccountStore) ConfirmTOTP(code string, now float64) ([]string, error) {
	var codes []string
	err := s.lock.With(func() error {
		admin, err := s.Load(true)
		if err != nil || admin == nil {
			return err
		}
		secret := pendingTOTPFromMap(admin, now)
		if secret == "" {
			return nil
		}
		if t, ok := admin["totp"].(map[string]any); ok && len(t) > 0 {
			return nil
		}
		step, ok := TOTPMatch(secret, code, int64(now), -1)
		if !ok {
			return nil
		}
		codes, err = NewRecoveryCodes()
		if err != nil {
			return err
		}
		hashes := make([]string, len(codes))
		for i, c := range codes {
			hashes[i] = RecoveryHash(c)
		}
		delete(admin, "totp_pending")
		admin["totp"] = map[string]any{
			"secret":    secret,
			"last_step": step,
			"recovery":  hashes,
		}
		return s.writeLocked(admin)
	})
	return codes, err
}

// RegenerateRecovery replaces all recovery codes with fresh ones and returns them in plaintext.
func (s *AccountStore) RegenerateRecovery() ([]string, error) {
	var codes []string
	err := s.lock.With(func() error {
		admin, err := s.Load(true)
		if err != nil || admin == nil {
			return err
		}
		t, ok := admin["totp"].(map[string]any)
		if !ok || len(t) == 0 {
			return nil
		}
		codes, err = NewRecoveryCodes()
		if err != nil {
			return err
		}
		hashes := make([]string, len(codes))
		for i, c := range codes {
			hashes[i] = RecoveryHash(c)
		}
		t["recovery"] = hashes
		return s.writeLocked(admin)
	})
	return codes, err
}

// DisableTOTP removes active and pending 2FA configuration. Returns whether active 2FA was on.
func (s *AccountStore) DisableTOTP() (bool, error) {
	var had bool
	err := s.lock.With(func() error {
		admin, err := s.Load(true)
		if err != nil || admin == nil {
			return err
		}
		if t, ok := admin["totp"].(map[string]any); ok && len(t) > 0 {
			had = true
		}
		delete(admin, "totp")
		delete(admin, "totp_pending")
		return s.writeLocked(admin)
	})
	return had, err
}

// CancelPendingTOTP cancels a pending enrolment without affecting active 2FA.
// Returns (cancelled, alreadyActive, err).
func (s *AccountStore) CancelPendingTOTP() (bool, bool, error) {
	var had, alreadyActive bool
	err := s.lock.With(func() error {
		admin, err := s.Load(true)
		if err != nil || admin == nil {
			return err
		}
		if t, ok := admin["totp"].(map[string]any); ok && len(t) > 0 {
			alreadyActive = true
			return nil
		}
		if _, ok := admin["totp_pending"]; ok {
			had = true
			delete(admin, "totp_pending")
			return s.writeLocked(admin)
		}
		return nil
	})
	return had, alreadyActive, err
}

// CheckSecondFactor verifies a TOTP or recovery code and burns it on success.
// Returns "totp", "recovery", or "".
func (s *AccountStore) CheckSecondFactor(code string, now float64) (string, error) {
	var result string
	err := s.lock.With(func() error {
		admin, err := s.Load(true)
		if err != nil || admin == nil {
			return err
		}
		t, ok := admin["totp"].(map[string]any)
		if !ok || len(t) == 0 {
			return nil
		}
		if LooksLikeTOTP(code) {
			sec, _ := t["secret"].(string)
			if sec == "" {
				return nil
			}
			lastStep := int64(-1)
			if v, ok := asInt64(t["last_step"]); ok {
				lastStep = v
			}
			step, ok := TOTPMatch(sec, code, int64(now), lastStep)
			if !ok {
				return nil
			}
			t["last_step"] = step
			if err := s.writeLocked(admin); err != nil {
				return err
			}
			result = "totp"
			return nil
		}
		given := RecoveryHash(code)
		recRaw, _ := t["recovery"].([]any)
		hit := ""
		for _, item := range recRaw {
			h, _ := item.(string)
			if subtle.ConstantTimeCompare([]byte(h), []byte(given)) == 1 {
				hit = h
			}
		}
		if hit == "" {
			return nil
		}
		kept := make([]string, 0, len(recRaw)-1)
		for _, item := range recRaw {
			h, _ := item.(string)
			if h != hit {
				kept = append(kept, h)
			}
		}
		t["recovery"] = kept
		if err := s.writeLocked(admin); err != nil {
			return err
		}
		result = "recovery"
		return nil
	})
	return result, err
}

// RemoveAllPasskeys removes all saved passkeys (used by CLI --remove-passkeys).
func (s *AccountStore) RemoveAllPasskeys() (int, error) {
	var count int
	err := s.lock.With(func() error {
		admin, err := s.Load(true)
		if err != nil || admin == nil {
			return err
		}
		rows, _ := admin["passkeys"].([]any)
		count = len(rows)
		delete(admin, "passkeys")
		if count > 0 {
			return s.writeLocked(admin)
		}
		return nil
	})
	return count, err
}

// AuthService coordinates credential verification, rate limiting, and session checks.
type AuthService struct {
	Accounts   *AccountStore
	Limiter    *RateLimiter
	Limiter2FA *RateLimiter
	Sessions   *SessionStore
	Enabled    bool

	dummyMu   sync.Mutex
	dummyHash string
	checks    chan struct{}
}

// NewAuthService creates an AuthService limiting concurrent Argon2id checks to 2.
func NewAuthService(accounts *AccountStore, limiter *RateLimiter, enabled bool, sessions *SessionStore) *AuthService {
	l2 := NewRateLimiter(10, limiter.Window)
	l2.Now = limiter.Now
	return &AuthService{
		Accounts:   accounts,
		Limiter:    limiter,
		Limiter2FA: l2,
		Sessions:   sessions,
		Enabled:    enabled,
		checks:     make(chan struct{}, 2),
	}
}

// CheckCredentials verifies user and password in constant time, limiting concurrency to 2.
func (a *AuthService) CheckCredentials(admin map[string]any, user, password string) bool {
	adminUser, _ := admin["user"].(string)
	userOK := admin != nil && subtle.ConstantTimeCompare([]byte(user), []byte(adminUser)) == 1

	a.checks <- struct{}{}
	defer func() { <-a.checks }()

	hashToCheck, _ := admin["hash"].(string)
	if admin == nil {
		a.dummyMu.Lock()
		if a.dummyHash == "" {
			b := make([]byte, 16)
			_, _ = rand.Read(b)
			if h, err := a.Accounts.hasher().Hash(base64.RawURLEncoding.EncodeToString(b)); err == nil {
				a.dummyHash = h
			}
		}
		hashToCheck = a.dummyHash
		a.dummyMu.Unlock()
	}
	pwOK := a.Accounts.hasher().Verify(hashToCheck, password)
	return userOK && pwOK
}

// IsLoggedIn reports whether the given session state represents a live authenticated session.
func (a *AuthService) IsLoggedIn(sessionUser, sessionFP, sid, touchIP string) bool {
	if !a.Enabled {
		return true
	}
	admin, err := a.Accounts.Load(false)
	if err != nil || admin == nil {
		return false
	}
	adminUser, _ := admin["user"].(string)
	if sessionUser != adminUser || sessionFP != Fingerprint(admin) {
		return false
	}
	if a.Sessions == nil {
		return true
	}
	if touchIP != "" {
		return a.Sessions.CheckAndTouch(sid, touchIP)
	}
	return a.Sessions.Valid(sid)
}

func asFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}
