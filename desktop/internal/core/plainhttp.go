//go:build !e2e

package core

// plainHTTPAllowed is always false in the real client: only HTTPS is ever accepted.
func plainHTTPAllowed(string) bool { return false }
