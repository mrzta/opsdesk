// Package passkey checks what a browser sends back for a passkey (WebAuthn), and keeps the challenges it must
// answer. Only what this app needs: no attestation, and the person is always verified.
package passkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	es256, edDSA, rs256 = -7, -8, -257
	TimeoutMS           = 60000

	maxID        = 1023
	maxData      = 4096
	maxPublicKey = 2048
	maxSignature = 1024

	flagPresent, flagVerified, flagNew = 0x01, 0x04, 0x40
)

// Algorithms are the kinds of key it takes, the preferred first.
var Algorithms = []int{es256, edDSA, rs256}

var (
	errUnreadable  = errors.New("The passkey answer was not readable.")
	errUnsupported = errors.New("That kind of passkey is not supported.")
	// ErrStale is an answer to a request that is used, unknown or too old.
	ErrStale = errors.New("The passkey request is out of date. Try again.")

	transportRe = regexp.MustCompile(`^[a-z-]{1,16}$`)
	b64         = base64.RawURLEncoding.Strict()
)

// Encode is base64url without padding.
func Encode(data []byte) string { return b64.EncodeToString(data) }

func decode(v any, most int) ([]byte, error) {
	text, ok := v.(string)
	if !ok || text == "" || len(text) > (most*4+2)/3 || strings.ContainsAny(text, "\r\n") {
		return nil, errUnreadable
	}
	data, err := b64.DecodeString(text)
	if err != nil {
		return nil, errUnreadable
	}
	return data, nil
}

// Party is where passkeys work: a host name, and the origin a browser names for it.
type Party struct{ ID, Origin string }

// PartyOf is the party of an https address with a name, or nil.
func PartyOf(address string) *Party {
	p, err := url.Parse(address)
	if err != nil {
		return nil
	}
	host := strings.ToLower(p.Hostname())
	if p.Scheme != "https" || host == "" || strings.Contains(host, ":") ||
		strings.ContainsFunc(host, func(r rune) bool { return r > 127 }) {
		return nil
	}
	origin := "https://" + host
	if port := p.Port(); port != "" && port != "443" { // a browser leaves the usual port out
		origin += ":" + port
	}
	return &Party{ID: host, Origin: origin}
}

func (p *Party) checkClient(raw []byte, kind string, challenge []byte) error {
	var data map[string]any
	if json.Unmarshal(raw, &data) != nil {
		return errUnreadable
	}
	if data["type"] != kind {
		return errors.New("The passkey answer was for something else.")
	}
	got, _ := data["challenge"].(string)
	if subtle.ConstantTimeCompare([]byte(got), []byte(Encode(challenge))) != 1 {
		return ErrStale
	}
	if data["origin"] != p.Origin {
		return errors.New("That passkey answer came from another address. Open " + p.Origin + ".")
	}
	if cross := data["crossOrigin"]; cross != nil && cross != false {
		return errors.New("A passkey cannot be used from inside another site.")
	}
	return nil
}

func (p *Party) checkDevice(raw []byte) (flags byte, count int64, err error) {
	if len(raw) < 37 {
		return 0, 0, errUnreadable
	}
	want := sha256.Sum256([]byte(p.ID))
	if subtle.ConstantTimeCompare(raw[:32], want[:]) != 1 {
		return 0, 0, errors.New("That passkey was made for another address.")
	}
	flags = raw[32]
	if flags&flagPresent == 0 || flags&flagVerified == 0 {
		return 0, 0, errors.New("Your device did not check it was you (fingerprint, face or PIN).")
	}
	return flags, int64(binary.BigEndian.Uint32(raw[33:37])), nil
}

func publicKey(der []byte, alg int) (crypto.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errors.New("That passkey's key was not readable.")
	}
	fits := false
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		fits = alg == es256 && k.Curve == elliptic.P256()
	case *rsa.PublicKey:
		fits = alg == rs256 && k.N.BitLen() >= 2048
	case ed25519.PublicKey:
		fits = alg == edDSA
	}
	if !fits {
		return nil, errUnsupported
	}
	return key, nil
}

// ID is the id a browser's answer names.
func ID(answer map[string]any) (string, error) {
	id, err := decode(answer["id"], maxID)
	return Encode(id), err
}

// VerifyNew checks a passkey that was just made, and is what to keep of it.
func (p *Party) VerifyNew(answer map[string]any, challenge []byte) (map[string]any, error) {
	id, err := decode(answer["id"], maxID)
	if err != nil {
		return nil, err
	}
	client, err := decode(answer["clientDataJSON"], maxData)
	if err != nil {
		return nil, err
	}
	if err := p.checkClient(client, "webauthn.create", challenge); err != nil {
		return nil, err
	}
	device, err := decode(answer["authenticatorData"], maxData)
	if err != nil {
		return nil, err
	}
	flags, count, err := p.checkDevice(device)
	if err != nil {
		return nil, err
	}
	// flags, counter, then: AAGUID (16), the id's length (2), the id, the key
	if flags&flagNew == 0 || len(device) < 55 {
		return nil, errUnreadable
	}
	n := int(binary.BigEndian.Uint16(device[53:55]))
	if n > maxID || len(device) < 55+n || !slices.Equal(device[55:55+n], id) {
		return nil, errors.New("The passkey answer does not match itself.")
	}
	number, _ := answer["publicKeyAlgorithm"].(float64)
	alg := int(number)
	if float64(alg) != number || !slices.Contains(Algorithms, alg) {
		return nil, errUnsupported
	}
	der, err := decode(answer["publicKey"], maxPublicKey)
	if err != nil {
		return nil, err
	}
	if _, err := publicKey(der, alg); err != nil {
		return nil, err
	}
	transports := []any{}
	list, _ := answer["transports"].([]any)
	for _, t := range list[:min(len(list), 8)] {
		if text, ok := t.(string); ok && transportRe.MatchString(text) {
			transports = append(transports, text)
		}
	}
	return map[string]any{
		"id": Encode(id), "public_key": Encode(der), "alg": alg, "count": count, "transports": transports,
	}, nil
}

// VerifyUse checks a signature by the saved passkey, and is its new counter.
func (p *Party) VerifyUse(answer map[string]any, challenge []byte, stored map[string]any) (int64, error) {
	client, err := decode(answer["clientDataJSON"], maxData)
	if err != nil {
		return 0, err
	}
	if err := p.checkClient(client, "webauthn.get", challenge); err != nil {
		return 0, err
	}
	device, err := decode(answer["authenticatorData"], maxData)
	if err != nil {
		return 0, err
	}
	_, count, err := p.checkDevice(device)
	if err != nil {
		return 0, err
	}
	signature, err := decode(answer["signature"], maxSignature)
	if err != nil {
		return 0, err
	}
	der, err := decode(stored["public_key"], maxPublicKey)
	if err != nil {
		return 0, err
	}
	alg, _ := stored["alg"].(float64)
	key, err := publicKey(der, int(alg))
	if err != nil {
		return 0, err
	}
	sum := sha256.Sum256(client)
	signed := append(slices.Clone(device), sum[:]...)
	hash := sha256.Sum256(signed)
	valid := false
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		valid = ecdsa.VerifyASN1(k, hash[:], signature)
	case *rsa.PublicKey:
		valid = rsa.VerifyPKCS1v15(k, crypto.SHA256, hash[:], signature) == nil
	case ed25519.PublicKey:
		valid = ed25519.Verify(k, signed, signature)
	}
	if !valid {
		return 0, errors.New("That passkey did not work.")
	}
	before, _ := stored["count"].(float64)
	if (before != 0 || count != 0) && count <= int64(before) {
		log.Printf("passkey %q: sign counter did not go up (%d after %d); it may have been copied", stored["name"], count, int64(before))
		return 0, errors.New("That passkey may have been copied. Remove it and add a new one.")
	}
	return count, nil
}

// Challenge waits for its answer.
type Challenge struct {
	Value   []byte
	Party   string
	purpose string
	key     string
	expires time.Time
}

// Challenges are kept in memory, the oldest first. Each works once.
type Challenges struct {
	mu   sync.Mutex
	rows []Challenge
}

const (
	maxChallenges = 200
	lifetime      = 5 * time.Minute
	// Login is the purpose anyone may ask a challenge for.
	Login = "login"
)

// New is a fresh challenge under key, or under a random key when that is empty.
func (c *Challenges) New(purpose, key, party string) (string, []byte) {
	value := make([]byte, 32)
	_, _ = rand.Read(value)
	if key == "" {
		id := make([]byte, 24)
		_, _ = rand.Read(id)
		key = Encode(id)
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rows = slices.DeleteFunc(c.rows, func(r Challenge) bool {
		return !r.expires.After(now) || r.purpose == purpose && r.key == key
	})
	for len(c.rows) >= maxChallenges {
		// A flood of public requests must not push out what a signed-in person is doing.
		i := max(0, slices.IndexFunc(c.rows, func(r Challenge) bool { return r.purpose == Login }))
		c.rows = slices.Delete(c.rows, i, i+1)
	}
	c.rows = append(c.rows, Challenge{value, party, purpose, key, now.Add(lifetime)})
	return key, value
}

// Take removes and returns it, whatever happens next; nil when unknown, used or too old.
func (c *Challenges) Take(purpose, key string) *Challenge {
	c.mu.Lock()
	defer c.mu.Unlock()
	i := slices.IndexFunc(c.rows, func(r Challenge) bool { return r.purpose == purpose && r.key == key })
	if i < 0 || key == "" {
		return nil
	}
	found := c.rows[i]
	c.rows = slices.Delete(c.rows, i, i+1)
	if !found.expires.After(time.Now()) {
		return nil
	}
	return &found
}
