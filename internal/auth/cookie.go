package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/jsonstate"
)

const (
	cookieName     = "__Host-opsdeskvpn" // so a browser takes it from this very server only, and over https
	cookieVersion  = "v1"
	signedInFor    = 12 * time.Hour     // since the last request
	signedInAtMost = 7 * 24 * time.Hour // since signing in
)

// SessionData is what the signed cookie holds.
type SessionData struct {
	SID       string           `json:"sid,omitempty"`
	User      string           `json:"user,omitempty"`
	FP        string           `json:"fp,omitempty"`
	CSRF      string           `json:"csrf,omitempty"`
	TwoFAUser string           `json:"twofa_user,omitempty"`
	TwoFAFP   string           `json:"twofa_fp,omitempty"`
	TwoFAAt   float64          `json:"twofa_at,omitempty"`
	TwoFANext string           `json:"twofa_next,omitempty"`
	Passkey   string           `json:"passkey,omitempty"`       // the challenge of a sign-in that is under way
	Grants    map[string]int64 `json:"invite_grants,omitempty"` // which invite links this browser opened, and when
	Permanent bool             `json:"permanent,omitempty"`     // signed in: twelve hours, also after the browser closes
	Exp       int64            `json:"exp,omitempty"`
}

// CookieCodec signs the session cookie. One that is wrong, too old or of another kind reads as an empty session.
type CookieCodec struct{ secret []byte }

// NewCookieCodec signs with the key in the state folder, which it makes the first time.
func NewCookieCodec(stateDir string) *CookieCodec {
	path := filepath.Join(stateDir, "secret_key")
	key, err := os.ReadFile(path)
	if err != nil || len(key) < 16 {
		key = []byte(hex.EncodeToString(randomBytes(32)))
		if err == nil || os.IsNotExist(err) {
			err = jsonstate.Write(path, key)
		}
		if err != nil {
			log.Printf("ERROR %s: %v. Everybody has to sign in again after a restart", path, err)
		}
	}
	return &CookieCodec{key}
}

func (c *CookieCodec) sign(payload string) string {
	mac := hmac.New(sha256.New, c.secret)
	mac.Write([]byte(cookieVersion + "." + payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (c *CookieCodec) encode(sd SessionData) string {
	sd.Exp = time.Now().Add(signedInFor).Unix()
	raw, _ := json.Marshal(sd)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return cookieVersion + "." + payload + "." + c.sign(payload)
}

// Decode reads a cookie's value.
func (c *CookieCodec) Decode(value string) SessionData {
	parts := strings.Split(value, ".")
	if len(parts) != 3 || parts[0] != cookieVersion || !Same(c.sign(parts[1]), parts[2]) {
		return SessionData{}
	}
	var sd SessionData
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(raw, &sd) != nil || time.Now().Unix() > sd.Exp {
		return SessionData{}
	}
	return sd
}

// ReadRequest is the session of a request.
func (c *CookieCodec) ReadRequest(r *http.Request) SessionData {
	ck, err := r.Cookie(cookieName)
	if err != nil {
		return SessionData{}
	}
	return c.Decode(ck.Value)
}

// set replaces what this answer set before: one answer has one session cookie.
func (c *CookieCodec) set(w http.ResponseWriter, ck *http.Cookie) {
	w.Header().Set("Vary", "Cookie")
	ck.Name, ck.Path, ck.HttpOnly, ck.Secure, ck.SameSite = cookieName, "/", true, true, http.SameSiteLaxMode
	w.Header()["Set-Cookie"] = slices.DeleteFunc(w.Header().Values("Set-Cookie"), func(v string) bool {
		return strings.HasPrefix(v, cookieName+"=")
	})
	http.SetCookie(w, ck)
}

// WriteCookie sets the session cookie: until the browser closes, or for twelve hours when signed in.
func (c *CookieCodec) WriteCookie(w http.ResponseWriter, sd SessionData) {
	if sd.Exp = 0; reflect.ValueOf(sd).IsZero() {
		c.ClearCookie(w)
		return
	}
	ck := &http.Cookie{Value: c.encode(sd)}
	if sd.Permanent {
		ck.Expires = time.Now().Add(signedInFor)
	}
	c.set(w, ck)
}

// ClearCookie takes the session cookie away.
func (c *CookieCodec) ClearCookie(w http.ResponseWriter) {
	c.set(w, &http.Cookie{MaxAge: -1, Expires: time.Unix(0, 0)})
}
