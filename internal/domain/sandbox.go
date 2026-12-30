package domain

import (
	"crypto/tls"
	"crypto/x509"
	"time"
)

// Sandbox is a Keeper that has a trusted certificate already, for the tests of others. Nobody can connect with it.
func Sandbox(name string, from, until time.Time) *Keeper {
	k := New(name, "", "")
	k.cert, k.trusted = &tls.Certificate{Leaf: &x509.Certificate{NotBefore: from, NotAfter: until}}, true
	return k
}
