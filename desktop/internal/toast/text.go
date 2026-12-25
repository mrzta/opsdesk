package toast

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"strings"
	"unicode"
)

const (
	maxTitle  = 100
	maxBody   = 400
	maxButton = 40
	maxKey    = 64 // the longest Tag or Group that every Windows 10 and 11 takes
)

// clean makes server text safe to show: valid UTF-8, no control or non-XML characters, at most
// limit runes.
func clean(s string, limit int) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' ' // keeps words apart
		case unicode.IsControl(r) || r == 0xFFFE || r == 0xFFFF:
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if runes := []rune(s); len(runes) > limit {
		s = strings.TrimSpace(string(runes[:limit-1])) + "…"
	}
	return s
}

func escape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s)) // a strings.Builder does not fail
	return b.String()
}

// key turns an id into a Tag or Group. Long or odd ones become a hash; "~" is not allowed in a
// plain id, so a hash can never be taken for one.
func key(id string) string {
	if id == "" {
		return ""
	}
	if len(id) <= maxKey && strings.IndexFunc(id, func(r rune) bool { return !idRune(r) }) < 0 {
		return id
	}
	sum := sha256.Sum256([]byte(id))
	return "h~" + hex.EncodeToString(sum[:16])
}

// group is never empty, because Windows removes by tag only inside a group.
func group(g string) string {
	if g == "" {
		return "general"
	}
	return key(g)
}

func idRune(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
		r == '.' || r == '_' || r == ':' || r == '-'
}
