package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/proxy"
)

// One address for the app (opsdesk/services/canonical.py): a visit by bare IP goes to the server's name when a
// certificate covers that name and it resolves.

const (
	certTTL   = time.Minute
	certRetry = 5 * time.Second
)

var (
	labelRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	certNameRe = regexp.MustCompile(`(?:dns:)?([a-z0-9_*.\-]+)`)
)

func isIPHost(host string) bool {
	_, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(host), "[]"))
	return err == nil
}

// normalizeCanonical is the address with no trailing slash, or "" when it is not scheme://name[:port].
func normalizeCanonical(text string) string {
	text = strings.TrimRight(strings.TrimSpace(text), "/")
	p, err := url.Parse(text)
	if text == "" || err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Hostname() == "" || p.User != nil ||
		p.Path != "" || p.RawQuery != "" || p.Fragment != "" || isIPHost(p.Hostname()) {
		return ""
	}
	out := p.Scheme + "://" + strings.ToLower(p.Hostname())
	if p.Port() == "" {
		return out
	}
	port, err := strconv.Atoi(p.Port())
	if err != nil || port > 65535 {
		return ""
	}
	if port == 0 {
		return out
	}
	return fmt.Sprintf("%s:%d", out, port)
}

func zoneHost(serverName, zone string) string {
	clean := func(s string) string { return strings.TrimRight(strings.ToLower(strings.TrimSpace(s)), ".") }
	zone, name := clean(zone), clean(serverName)
	if zone == "" {
		return ""
	}
	if name == zone || strings.HasSuffix(name, "."+zone) {
		return name
	}
	label, _, _ := strings.Cut(name, ".")
	if !labelRe.MatchString(label) {
		return ""
	}
	return label + "." + zone
}

func certCovers(cert map[string]any, host, zone string, now int64) bool {
	if present, _ := cert["present"].(bool); !present || host == "" {
		return false
	}
	if end, ok := cert["not_after_epoch"].(float64); ok && int64(end) <= now {
		return false
	}
	var text []string
	for _, k := range []string{"sans", "subject", "subjectAltName"} {
		if v := cert[k]; v != nil {
			text = append(text, fmt.Sprint(v))
		}
	}
	for _, m := range certNameRe.FindAllStringSubmatch(strings.ToLower(strings.Join(text, " ")), -1) {
		name := strings.TrimRight(m[1], ".")
		if name == host || (name == "*."+zone && strings.HasSuffix(host, "."+zone) && strings.Count(host, ".") >= 2) {
			return true
		}
	}
	return false
}

// certStatus is kept for a minute of its own: a change elsewhere does not drop it.
func (s *Server) certStatus(ctx context.Context) map[string]any {
	s.certMu.Lock()
	defer s.certMu.Unlock()
	if time.Now().Before(s.certUntil) {
		return s.cert
	}
	var cert map[string]any
	keep := certTTL
	if s.Helper == nil {
		return nil
	}
	if err := s.Helper.JSON(ctx, &cert, "cert-status"); err != nil {
		cert, keep = nil, certRetry
	}
	s.cert, s.certUntil = cert, time.Now().Add(keep)
	return cert
}

func (s *Server) canonicalURL(ctx context.Context) string {
	if s.Config.CanonicalURL != "" {
		return normalizeCanonical(s.Config.CanonicalURL)
	}
	cert := s.certStatus(ctx)
	zone, _ := cert["zone"].(string)
	host := zoneHost(s.Config.ServerName, zone)
	if !certCovers(cert, host, strings.TrimRight(strings.ToLower(strings.TrimSpace(zone)), "."), s.nowTime().Unix()) {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if found, err := net.DefaultResolver.LookupIP(ctx, "ip4", host); err != nil || len(found) == 0 {
		return ""
	}
	if s.Config.AppPort != 0 && s.Config.AppPort != 443 {
		return fmt.Sprintf("https://%s:%d", host, s.Config.AppPort)
	}
	return "https://" + host
}

// canonicalTarget is where a visit by bare IP has to go instead, or "". Devices keep using the VPN address:
// they pin the certificate's key.
func (s *Server) canonicalTarget(r *http.Request) string {
	path := r.URL.Path
	bearer, _ := apptokens.ExtractBearerToken(r.Header.Get("Authorization"))
	if path == "/api/health" || strings.HasPrefix(path, "/pc/") || strings.HasPrefix(path, "/api/v1/device") {
		return ""
	}
	if bearer && (strings.HasPrefix(path, "/api/agent/") || slices.Contains([]string{"/api/stream",
		"/api/v1/ops/app.status", "/api/v1/ops/app.set_exit", "/api/v1/ops/logs.send"}, path)) {
		return ""
	}
	at := s.canonicalURL(r.Context())
	if at == "" || !isIPHost(proxy.StripPort(proxy.ClientHost(r, s.Config.TrustedProxies))) {
		return ""
	}
	return at + r.URL.RequestURI()
}
