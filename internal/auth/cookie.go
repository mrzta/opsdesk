package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	SessionCookieName = "opsdeskvpn"
	cookieVersion     = "v1"
)

// SessionData is the signed payload stored inside the opsdeskvpn cookie.
type SessionData struct {
	SID       string           `json:"sid,omitempty"`
	User      string           `json:"user,omitempty"`
	FP        string           `json:"fp,omitempty"`
	CSRF      string           `json:"csrf,omitempty"`
	TwoFAUser string           `json:"twofa_user,omitempty"`
	TwoFAFP   string           `json:"twofa_fp,omitempty"`
	TwoFAAt   float64          `json:"twofa_at,omitempty"`
	TwoFANext string           `json:"twofa_next,omitempty"`
	SetupAt   float64          `json:"setup_at,omitempty"`
	Passkey   string           `json:"passkey,omitempty"`       // the challenge of a sign-in that is under way
	Grants    map[string]int64 `json:"invite_grants,omitempty"` // which invite links this browser opened, and when
	Permanent bool             `json:"permanent,omitempty"`     // signed in: twelve hours, also after the browser closes
	Exp       int64            `json:"exp,omitempty"`
}

// IsEmpty reports whether the session has no fields worth persisting.
func (s SessionData) IsEmpty() bool {
	return s.SID == "" && s.User == "" && s.FP == "" && s.CSRF == "" &&
		s.TwoFAUser == "" && s.TwoFAFP == "" && s.TwoFAAt == 0 && s.TwoFANext == "" && s.SetupAt == 0 && s.Passkey == "" && len(s.Grants) == 0
}

// Clear removes all fields from the session.
func (s *SessionData) Clear() {
	*s = SessionData{}
}

// CookieCodec signs and verifies the opsdeskvpn session cookie using HMAC-SHA256.
// Invalid cookies (including old Python/Flask cookies) always decode as an empty SessionData.
type CookieCodec struct {
	secret []byte
	Now    func() time.Time
}

var secretKeyMu sync.Mutex

// LoadOrCreateSecretKey loads stateDir/secret_key (or creates a 32-byte random hex key, mode 0600).
func LoadOrCreateSecretKey(stateDir string) ([]byte, error) {
	secretKeyMu.Lock()
	defer secretKeyMu.Unlock()
	path := filepath.Join(stateDir, "secret_key")
	if data, err := os.ReadFile(path); err == nil && len(data) >= 16 {
		return data, nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	key := []byte(hex.EncodeToString(buf))
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// NewCookieCodec builds a CookieCodec with the given signing secret.
func NewCookieCodec(secret []byte) *CookieCodec {
	cp := make([]byte, len(secret))
	copy(cp, secret)
	return &CookieCodec{secret: cp, Now: time.Now}
}

func (c *CookieCodec) now() time.Time {
	if c.Now == nil {
		return time.Now()
	}
	return c.Now()
}

func (c *CookieCodec) sign(payloadB64 string) string {
	mac := hmac.New(sha256.New, c.secret)
	mac.Write([]byte(cookieVersion))
	mac.Write([]byte("."))
	mac.Write([]byte(payloadB64))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// Encode serializes and signs sd into a cookie value, good for twelve hours from now.
func (c *CookieCodec) Encode(sd SessionData) (string, error) {
	sd.Exp = c.now().Unix() + DefaultLifeSec
	raw, err := json.Marshal(sd)
	if err != nil {
		return "", err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(raw)
	sig := c.sign(payloadB64)
	return cookieVersion + "." + payloadB64 + "." + sig, nil
}

// Decode verifies and parses a cookie value. Any malformed, expired, tampered,
// or legacy Flask cookie returns an empty SessionData (never an error).
func (c *CookieCodec) Decode(value string) SessionData {
	if value == "" {
		return SessionData{}
	}
	parts := strings.Split(value, ".")
	if len(parts) != 3 || parts[0] != cookieVersion {
		return SessionData{}
	}
	wantSig := c.sign(parts[1])
	if !hmac.Equal([]byte(wantSig), []byte(parts[2])) {
		return SessionData{}
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return SessionData{}
	}
	var sd SessionData
	if err := json.Unmarshal(raw, &sd); err != nil {
		return SessionData{}
	}
	if sd.Exp > 0 && c.now().Unix() > sd.Exp {
		return SessionData{}
	}
	return sd
}

// ReadRequest decodes the opsdeskvpn cookie from r.
func (c *CookieCodec) ReadRequest(r *http.Request) SessionData {
	ck, err := r.Cookie(SessionCookieName)
	if err != nil {
		return SessionData{}
	}
	return c.Decode(ck.Value)
}

// set replaces what this answer set before: one answer has one session cookie.
func (c *CookieCodec) set(w http.ResponseWriter, ck *http.Cookie) {
	w.Header().Set("Vary", "Cookie")
	ck.Name, ck.Path, ck.HttpOnly, ck.Secure, ck.SameSite = SessionCookieName, "/", true, true, http.SameSiteLaxMode
	old := w.Header().Values("Set-Cookie")
	w.Header()["Set-Cookie"] = slices.DeleteFunc(slices.Clone(old), func(v string) bool {
		return strings.HasPrefix(v, SessionCookieName+"=")
	})
	http.SetCookie(w, ck)
}

// WriteCookie sets the session cookie: until the browser closes, or for twelve hours when signed in.
func (c *CookieCodec) WriteCookie(w http.ResponseWriter, sd SessionData) {
	if sd.IsEmpty() {
		c.ClearCookie(w)
		return
	}
	val, err := c.Encode(sd)
	if err != nil {
		return
	}
	ck := &http.Cookie{Value: val}
	if sd.Permanent {
		ck.Expires = c.now().Add(DefaultLifeSec * time.Second)
	}
	c.set(w, ck)
}

// ClearCookie expires the session cookie.
func (c *CookieCodec) ClearCookie(w http.ResponseWriter) {
	c.set(w, &http.Cookie{MaxAge: -1, Expires: time.Unix(0, 0)})
}
