// Package proxy says who really asks when OPSDESK_TRUSTED_PROXY names a proxy in front of this server. What anybody
// else claims in a header is not believed.
package proxy

import (
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

var hostRe = regexp.MustCompile(`^(?:[A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?$`)

// ParseNetworks reads addresses and networks with spaces or commas between them. What is neither is left out.
func ParseNetworks(text string) []netip.Prefix {
	var out []netip.Prefix
	for word := range strings.FieldsSeq(strings.ReplaceAll(text, ",", " ")) {
		if p, err := netip.ParsePrefix(word); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(word); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// StripPort is the address of host:port.
func StripPort(address string) string {
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return strings.Trim(address, "[]")
}

// IsTrusted is whether an address is one of the proxies.
func IsTrusted(address string, trusted []netip.Prefix) bool {
	ip, err := netip.ParseAddr(address)
	return err == nil && slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// said is all lines of a header as one. A proxy may add a line of its own after the one that the visitor sent, and only
// what comes last is from the proxy.
func said(r *http.Request, header string) string { return strings.Join(r.Header.Values(header), ",") }

// ClientIP is the address of who asks: the last one in X-Forwarded-For that is not a trusted proxy.
func ClientIP(r *http.Request, trusted []netip.Prefix) string {
	ip := StripPort(r.RemoteAddr)
	hops := strings.Split(said(r, "X-Forwarded-For"), ",")
	for _, hop := range slices.Backward(hops) {
		claimed, err := netip.ParseAddr(strings.TrimSpace(hop))
		if err != nil || !IsTrusted(ip, trusted) {
			break
		}
		ip = claimed.String()
	}
	return ip
}

// ClientHost is the name in the address bar.
func ClientHost(r *http.Request, trusted []netip.Prefix) string {
	named := said(r, "X-Forwarded-Host")
	named = strings.TrimSpace(named[strings.LastIndex(named, ",")+1:])
	if IsTrusted(StripPort(r.RemoteAddr), trusted) && hostRe.MatchString(named) {
		return named
	}
	return r.Host
}
