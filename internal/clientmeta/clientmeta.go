// Package clientmeta ports the pure client metadata helpers from
// opsdesk/services/clientmeta.py.
package clientmeta

import (
	"fmt"
	"strings"

	"github.com/mrzta/opsdesk/internal/formatting"
)

const TextMax = 120

type typeHint struct {
	kind  string
	hints []string
}

var typeHints = []typeHint{
	{"tablet", []string{"ipad", "tablet", "galaxy-tab", "tab-"}},
	{"phone", []string{"iphone", "samsung", "pixel", "android", "oneplus", "huawei", "phone"}},
	{"router", []string{"router", "openwrt", "pfsense", "unifi", "gateway"}},
	{"server", []string{"pve", "proxmox", "storage", "ubuntu", "nas", "server", "debian", "truenas"}},
	{"laptop", []string{"lenovo", "mac", "macbook", "thinkpad", "laptop", "notebook"}},
	{"desktop", []string{"desktop", "thinkcentre", "windows", "pc-", "-pc"}},
	{"tv", []string{"tv", "television", "roku", "appletv", "chromecast"}},
}

// TypeLabels maps device type slugs to display labels.
var TypeLabels = map[string]string{
	"phone":   "Phone",
	"tablet":  "Tablet",
	"laptop":  "Laptop",
	"desktop": "Desktop",
	"server":  "Server",
	"router":  "Router",
	"tv":      "TV",
	"other":   "Other",
}

// GuessType guesses a device type from the client name.
func GuessType(name string) string {
	low := strings.ToLower(name)
	for _, th := range typeHints {
		for _, h := range th.hints {
			if strings.Contains(low, h) {
				return th.kind
			}
		}
	}
	return "other"
}

// CleanText trims, collapses whitespace to a single line, and caps at TextMax bytes/runes.
func CleanText(value string) string {
	text := strings.Join(strings.Fields(value), " ")
	runes := []rune(text)
	if len(runes) > TextMax {
		return string(runes[:TextMax])
	}
	return text
}

// ExpiryStatus describes a client's expiry state matching expiry_status().
func ExpiryStatus(expiresAt, expiredAt, now int64) map[string]any {
	if expiresAt == 0 && expiredAt == 0 {
		return map[string]any{
			"state":      "none",
			"expires_at": int64(0),
			"expired_at": int64(0),
			"label":      "",
			"left_secs":  int64(0),
		}
	}
	if expiredAt != 0 || (expiresAt != 0 && expiresAt <= now) {
		when := expiresAt
		if when == 0 {
			when = expiredAt
		}
		expAt := expiredAt
		if expAt == 0 {
			expAt = when
		}
		return map[string]any{
			"state":      "expired",
			"expires_at": expiresAt,
			"expired_at": expAt,
			"label":      "Expired on " + formatting.AbsTime(when),
			"when":       when,
			"left_secs":  int64(0),
		}
	}
	secs := expiresAt - now
	var label string
	switch {
	case secs < 3600:
		unit := min(int64(59), max(int64(1), (secs+59)/60))
		label = fmt.Sprintf("Temporary · %s left", formatting.Plural(int(unit), "minute"))
	case secs < 86400:
		unit := min(int64(23), (secs+3599)/3600)
		label = fmt.Sprintf("Temporary · %s left", formatting.Plural(int(unit), "hour"))
	default:
		unit := (secs + 86399) / 86400
		label = fmt.Sprintf("Temporary · %s left", formatting.Plural(int(unit), "day"))
	}
	return map[string]any{
		"state":      "active",
		"expires_at": expiresAt,
		"expired_at": int64(0),
		"label":      label,
		"when":       expiresAt,
		"left_secs":  secs,
	}
}

// RoutingLines returns the non-secret routing lines from a WireGuard client config.
func RoutingLines(conf string) []string {
	keys := map[string]bool{
		"address":             true,
		"dns":                 true,
		"endpoint":            true,
		"allowedips":          true,
		"persistentkeepalive": true,
	}
	var out []string
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimRight(line, "\r")
		k, _, _ := strings.Cut(line, "=")
		if keys[strings.ToLower(strings.TrimSpace(k))] {
			out = append(out, line)
		}
	}
	return out
}
