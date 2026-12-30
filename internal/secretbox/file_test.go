package secretbox

import (
	"bytes"
	"errors"
	"testing"
)

func TestLockedFile(t *testing.T) {
	plain := []byte("PrivateKey = secret")
	one, two := LockFile(plain, "a long password"), LockFile(plain, "a long password")
	if bytes.Contains(one, []byte("PrivateKey")) || bytes.Equal(one, two) || !IsLocked(one) || IsLocked(plain) {
		t.Fatal("not locked, or twice the same")
	}
	if len(one) != len(plain)+FileMore {
		t.Errorf("%d bytes more", len(one)-len(plain))
	}
	if got, err := OpenFile(one, "a long password"); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("%q %v", got, err)
	}
	bad := map[string][]byte{"nothing": nil, "not locked": plain, "only the head": []byte(fileHead), "cut": one[:len(one)-1], "half": one[:60]}
	for i := range one { // every byte counts: head, salt, nonce and text
		if i%9 == 0 {
			b := bytes.Clone(one)
			b[i] ^= 1
			bad["changed at "+string(rune('a'+i/9))] = b
		}
	}
	for what, data := range bad {
		if got, err := OpenFile(data, "a long password"); !errors.Is(err, ErrPassword) || got != nil {
			t.Errorf("%s: %q %v", what, got, err)
		}
	}
	if _, err := OpenFile(one, "a long passworD"); !errors.Is(err, ErrPassword) {
		t.Error("another password opens it")
	}
}
