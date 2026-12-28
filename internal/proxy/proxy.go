// Package proxy ports opsdesk/web/proxy.py (OPSDESK_TRUSTED_PROXY).
package proxy

import (
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
)

var hostRe = regexp.MustCompile(`^(?:[A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?$`)

// ParseNetworks parses space- or comma-separated IPs/CIDRs into prefixes.
// Invalid entries are skipped, matching opsdesk/web/proxy.py:networks.
func ParseNetworks(text string) []netip.Prefix {
	var out []netip.Prefix
	normalized := strings.ReplaceAll(text, ",", " ")
	for _, word := range strings.Fields(normalized) {
		if p, err := netip.ParsePrefix(word); err == nil {
			out = append(out, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(word); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// StripPort removes the TCP port from host:port or [v6]:port.
func StripPort(remoteAddr string) string {
	raw := strings.TrimSpace(remoteAddr)
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(raw, "[]")
}

// IsTrusted reports whether addr falls within any trusted prefix.
func IsTrusted(addr string, trusted []netip.Prefix) bool {
	if len(trusted) == 0 {
		return false
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	for _, p := range trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientIP returns the visitor's IP address (port stripped), walking
// X-Forwarded-For from the right when RemoteAddr is a trusted proxy.
func ClientIP(r *http.Request, trusted []netip.Prefix) string {
	ip := StripPort(r.RemoteAddr)
	if !IsTrusted(ip, trusted) {
		return ip
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			hop := strings.TrimSpace(parts[i])
			parsed, err := netip.ParseAddr(hop)
			if err != nil {
				break
			}
			ip = parsed.String()
			if !IsTrusted(ip, trusted) {
				break
			}
		}
	}
	return ip
}

// ClientHost returns the effective Host header, honouring X-Forwarded-Host
// only when RemoteAddr is a trusted proxy.
func ClientHost(r *http.Request, trusted []netip.Prefix) string {
	host := r.Host
	if !IsTrusted(StripPort(r.RemoteAddr), trusted) {
		return host
	}
	if xfh := r.Header.Get("X-Forwarded-Host"); xfh != "" {
		parts := strings.Split(xfh, ",")
		last := strings.TrimSpace(parts[len(parts)-1])
		if hostRe.MatchString(last) {
			return last
		}
	}
	return host
}
