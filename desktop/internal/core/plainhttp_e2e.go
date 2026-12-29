//go:build e2e

package core

import (
	"net/url"
	"strings"
)

// allowPlainHTTP is set only by the end-to-end test program, built with the e2e tag.
var allowPlainHTTP bool

// AllowPlainHTTPForTest lets the e2e build use http:// on loopback only.
func AllowPlainHTTPForTest() { allowPlainHTTP = true }

func plainHTTPAllowed(raw string) bool {
	if !allowPlainHTTP {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}
