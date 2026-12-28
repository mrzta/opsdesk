// Package address turns what a person types or pastes into the one canonical origin of an
// OpsDesk server. Only https is accepted; a pasted /app... path is dropped, everything else
// that is not part of an origin is refused.
package address

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	"wintray/brand"
)

const maxInput = 2048

var (
	errEmpty  = errors.New("Enter the address of your " + brand.This.Name + " server, such as https://opsdesk.example.com:8090.")
	errScheme = errors.New("The address must start with https://.")
	errUser   = errors.New("Enter only the address, without a user name.")
	errExtra  = errors.New("Enter only the address, without a path, query or #.")
	errShape  = errors.New("That does not look like an address. Use https:// followed by the server name.")
)

// Parse returns the canonical origin "https://host[:port]" with no trailing slash.
func Parse(input string) (string, error) {
	raw := strings.TrimSpace(input)
	if raw == "" {
		return "", errEmpty
	}
	if len(raw) > maxInput {
		return "", errShape
	}
	if i := strings.Index(raw, "://"); i >= 0 {
		if !strings.EqualFold(raw[:i], "https") {
			return "", errScheme
		}
		raw = "https://" + raw[i+3:]
	} else {
		raw = "https://" + raw
	}
	if strings.ContainsAny(raw, "?#") {
		return "", errExtra
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return "", errShape
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return "", errShape
	}
	if u.User != nil {
		return "", errUser
	}
	path := u.EscapedPath()
	if path != "" && path != "/" {
		if path != "/app" && !strings.HasPrefix(path, "/app/") {
			return "", errExtra
		}
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || strings.ContainsAny(host, "/@?#\\%") {
		return "", errShape
	}
	if net.ParseIP(host) == nil && !validHostName(host) {
		return "", errShape
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", errShape
		}
		if n == 443 {
			port = ""
		} else {
			port = strconv.Itoa(n)
		}
	}
	hostPart := host
	if strings.Contains(host, ":") {
		hostPart = "[" + host + "]"
	}
	if port != "" {
		hostPart = net.JoinHostPort(host, port)
	}
	return "https://" + hostPart, nil
}

// Candidates are the origins that a typed address can mean. Without a port that is the usual one for
// https and the one OpsDesk uses by itself.
func Candidates(input string) ([]string, error) {
	origin, err := Parse(input)
	if err != nil {
		return nil, err
	}
	rest := strings.TrimSpace(input)
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if u, err := url.Parse("https://" + rest); err != nil || u.Port() != "" {
		return []string{origin}, nil
	}
	return []string{origin, origin + ":8090"}, nil
}

func validHostName(host string) bool {
	if len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
