package logship

import (
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// Info, Warn and Error are the central log's levels.
	Info  = "info"
	Warn  = "warn"
	Error = "error"

	maxTextRunes = 2000
)

var (
	levelTag = regexp.MustCompile(`(?i)(^|:\s+)\[(info|warn|warning|error|err)\]\s+`)

	tsLogFile = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(.*)$`)
	tsRFC     = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\S+)\s+(.*)$`)

	reUserPath = regexp.MustCompile(`(?i)([a-z]:[\\/](?:users|documents and settings)[\\/])[^\\/\r\n"'<>|?*:]+`)
	reUserUNC  = regexp.MustCompile(`(?i)(\\\\[^\\/\s]+\\users\\)[^\\/\r\n"'<>|?*:]+`)
	reUserEnv  = regexp.MustCompile(`(?i)%userprofile%`)

	reWGKey      = regexp.MustCompile(`[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=`)
	reODK        = regexp.MustCompile(`\bodk_[A-Za-z0-9._~+/=-]+`)
	reAuthHeader = regexp.MustCompile(`(?i)\b(authorization)\s*:\s*[^\r\n]+`)
	reBearer     = regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+`)
	reCookie     = regexp.MustCompile(`(?i)\b(set-cookie|cookie)\s*:\s*[^\r\n]+`)
	reKeyEq      = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|key)\s*=\s*("[^"]*"|'[^']*'|[^\s,;]+)`)
	reKeyColon   = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|key)\s*:\s*("[^"]*"|'[^']*'|[^\s,;]+)`)

	reOneTimeURL  = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]*(?:/pc/join(?:[/?#]|\b)|/invite(?:/|\b)|/reset(?:/|\b)|/redeem(?:/|\b)|/activate(?:/|\b)|/verify(?:/|\b))[^\s"'<>]*`)
	reOneTimePath = regexp.MustCompile(`(?i)(^|[\s"'(=])(/(?:pc/join|invite|reset|redeem|activate|verify)(?:[/?][^\s"'<>)]*)?)`)
	reURLQuery    = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^\s?#"'<>]+)\?[^\s"'<>]*`)
	rePathQuery   = regexp.MustCompile(`(^|[\s"'(=])(/[A-Za-z0-9._~%/@!$&*+,;=-]+)\?[^\s"'<>)]*`)

	reErrorWords = []string{
		"could not", "cannot ", "can not", "failed", "failure", "error", "damaged",
		"invalid", "not valid", "refused", "rejected", "not accepted", "not sent",
		"not saved", "not removed", "not started", "not installed", "not shown",
		"not written", "not read", "not used", "not applied", "not opened", "not closed", "not found",
		"not allowed", "not possible", "too large", "too long", "stopped working",
		"denied", "dropped", "panic", "missing", "corrupt", "broken", "unexpected", "did not",
	}
	reWarnWords = []string{
		"disconnected", "connection lost", "was lost", "lost", "retry", "retrying",
		"trying again", "tried again", "again in", "starting again", "held back",
		"ignored", "faster than", "skipped", "timeout", "timed out", "interrupted",
		"not reachable", "not usable", "unreachable", "unavailable", "no answer",
		"offline", "vpn page stopped", "engine stopped", "still running", "will be tried", "with warning",
	}
)

// ParseLine splits a log file line into its device time (unix seconds) and the message
// after the timestamp. A line without a known timestamp uses now.
func ParseLine(raw string, now time.Time) (float64, string) {
	raw = strings.TrimRight(raw, "\r\n")
	if m := tsLogFile.FindStringSubmatch(raw); m != nil {
		if t, err := time.ParseInLocation("2006-01-02 15:04:05", m[1], time.Local); err == nil {
			return unixFloat(t), m[2]
		}
	}
	if m := tsRFC.FindStringSubmatch(raw); m != nil {
		if t, err := time.Parse(time.RFC3339Nano, m[1]); err == nil {
			return unixFloat(t), m[2]
		}
		if t, err := time.Parse(time.RFC3339, m[1]); err == nil {
			return unixFloat(t), m[2]
		}
	}
	return unixFloat(now), raw
}

func unixFloat(t time.Time) float64 {
	return float64(t.Unix()) + float64(t.Nanosecond())/1e9
}

func limitRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n])
}

func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			return -1
		default:
			return r
		}
	}, s)
}

// CleanText makes one log line safe and small before it leaves this PC: Windows user names
// in paths become ~, secrets and one-time links are hidden, control characters go and the
// text is cut to 2000 characters.
func CleanText(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = stripControl(s)
	s = limitRunes(s, 8192) // no secret beyond what could be sent matters

	s = reUserPath.ReplaceAllString(s, `${1}~`)
	s = reUserUNC.ReplaceAllString(s, `${1}~`)
	s = reUserEnv.ReplaceAllString(s, `~`)

	s = reOneTimeURL.ReplaceAllString(s, `[link]`)
	s = reOneTimePath.ReplaceAllString(s, `${1}[link]`)
	s = reURLQuery.ReplaceAllString(s, `$1`)
	s = rePathQuery.ReplaceAllString(s, `${1}${2}`)

	s = reWGKey.ReplaceAllString(s, `[hidden]`)
	s = reODK.ReplaceAllString(s, `[hidden]`)
	s = reAuthHeader.ReplaceAllString(s, `${1}: [hidden]`)
	s = reBearer.ReplaceAllString(s, `${1} [hidden]`)
	s = reCookie.ReplaceAllString(s, `${1}: [hidden]`)
	s = reKeyEq.ReplaceAllString(s, `${1}=[hidden]`)
	s = reKeyColon.ReplaceAllString(s, `${1}: [hidden]`)

	s = strings.TrimSpace(s)
	return limitRunes(s, maxTextRunes)
}

// splitTag removes an explicit [info]/[warn]/[error] level tag while keeping an optional
// "window: " style prefix in front of it.
func splitTag(text string) (string, string, bool) {
	loc := levelTag.FindStringSubmatchIndex(text)
	if loc == nil {
		return "", text, false
	}
	tag := strings.ToLower(text[loc[4]:loc[5]])
	switch tag {
	case "warning":
		tag = Warn
	case "err":
		tag = Error
	}
	rest := text[:loc[0]] + text[loc[2]:loc[3]] + text[loc[1]:]
	return tag, rest, true
}

func hasAnyLower(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// Classify gives one message its level and part. Explicit [warn]/[error] tags win; else a
// failure is error, a lost connection or retry is warn, and everything else is info.
func Classify(text, defaultPart string) (level, part, clean string) {
	level, rest, tagged := splitTag(text)
	lower := strings.ToLower(rest)
	if !tagged {
		switch {
		case hasAnyLower(lower, reErrorWords):
			level = Error
		case hasAnyLower(lower, reWarnWords):
			level = Warn
		default:
			level = Info
		}
	}
	part = classifyPart(lower, defaultPart)
	clean = CleanText(rest)
	if clean == "" {
		clean = "[empty]"
	}
	return level, part, clean
}

func classifyPart(lower, defaultPart string) string {
	switch {
	case strings.Contains(lower, "exit node") || strings.HasPrefix(strings.TrimSpace(lower), "exit:"):
		return "exit"
	case strings.Contains(lower, "panic") || strings.Contains(lower, "crash") || strings.Contains(lower, "stack "):
		return "crash"
	case strings.Contains(lower, "update") || strings.Contains(lower, "installer:") ||
		strings.Contains(lower, "installing version"):
		return "update"
	case strings.Contains(lower, "vpn") || strings.Contains(lower, "wireguard") ||
		strings.Contains(lower, "tunnel") || strings.Contains(lower, "kill switch") ||
		strings.Contains(lower, "leak"):
		return "vpn"
	case strings.Contains(lower, "sign-in") || strings.Contains(lower, "sign in") ||
		strings.Contains(lower, "signin") || strings.Contains(lower, "signed in") ||
		strings.Contains(lower, "signed out") || strings.Contains(lower, "token"):
		return "sign-in"
	case strings.Contains(lower, "job ") || strings.Contains(lower, "term ") ||
		strings.Contains(lower, "files.") || strings.Contains(lower, "power.") ||
		strings.Contains(lower, "hello "):
		return "jobs"
	case strings.HasPrefix(strings.TrimSpace(lower), "agent") ||
		strings.Contains(lower, "managing") || strings.Contains(lower, "refused ") && strings.Contains(lower, "job"):
		return "agent"
	case strings.Contains(lower, "window") || strings.Contains(lower, "page ") ||
		strings.Contains(lower, "server page") || strings.Contains(lower, "start page") ||
		strings.Contains(lower, "page engine") || strings.Contains(lower, "navigation") ||
		strings.Contains(lower, "download") || strings.Contains(lower, "web engine") ||
		strings.Contains(lower, "permission") || strings.Contains(lower, "resource") ||
		strings.Contains(lower, "message from") || strings.Contains(lower, "browser") ||
		strings.Contains(lower, "desk ") || strings.Contains(lower, "desk:") ||
		strings.HasPrefix(strings.TrimSpace(lower), "place "):
		return "page"
	}
	if defaultPart == "" {
		return "app"
	}
	return defaultPart
}
