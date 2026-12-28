package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

func TestSignNeedsTheRightKey(t *testing.T) {
	// An all-zero test value, not a key anyone uses.
	secret := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SeedSize))
	other, _, _ := ed25519.GenerateKey(nil)
	for name, c := range map[string]struct {
		secret string
		built  ed25519.PublicKey
		ok     bool
	}{"missing": {"", nil, false}, "not a key": {"abc", nil, false}, "mismatch": {secret, other, false}, "good": {secret, nil, true}} {
		if _, err := sign(c.secret, "1.2.3", []byte("x"), c.built); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
