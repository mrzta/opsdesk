// Package logs is the central log: what this server, its pages and the apps have to say, in one SQLite file.
// Every line has its secrets masked before it is kept.
package logs

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxText = 2000
	masked  = "***"
)

// Go's patterns cannot look at the character before a match, so those of `after` are tried at every place where
// that character allows it.
type rule struct {
	re    *regexp.Regexp
	keep  string            // what replaces the match; $1 and $2 are its groups
	after func(b rune) bool // nil: anywhere. b is the character before, or -1 at the start
	next  func(b rune) bool // nil: anything may follow
}

func word(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

func keyChar(r rune) bool { return r < 128 && (word(r) && r != '_' || strings.ContainsRune("+/=", r)) }

func notAfter(more string) func(rune) bool {
	return func(b rune) bool { return b < 0 || !word(b) && !strings.ContainsRune(more, b) }
}

var (
	controls = regexp.MustCompile(`[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x{9f}\x{2028}\x{2029}]`)
	breaks   = regexp.MustCompile(`[\x00-\x1f\x7f-\x{9f}\x{2028}\x{2029}]+`)
	codes    = regexp.MustCompile(`(/(?:act|enrol|join|i)/|[?&](?:token|code)=)[^/?&\s"]+`)

	query = `\?[^\s"'<>)\]]*`
	rules = []rule{
		{regexp.MustCompile(`(?i)^([a-z][a-z0-9+.-]*://[^\s?#"'<>]+)` + query), "${1}?" + masked, notAfter(".+-"), nil},
		{regexp.MustCompile(`^(/[^\s?#"'<>]*)` + query), "${1}?" + masked, notAfter("."), nil},
		{regexp.MustCompile(`(?i)^((?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:/[^\s?#"'<>]*)?)` + query), "${1}?" + masked, notAfter(".-"), nil},
		{regexp.MustCompile(`(?i)\b((?:set-)?cookie|(?:proxy-)?authorization)(["']?\s*:)[^\n]+`), "${1}${2} " + masked, nil, nil},
		{regexp.MustCompile(`(?i)(/(?:act|enrol|join|i)/|[?&](?:token|code|key|sig|signature)=)[^/?&\s"'<>]+`), "${1}" + masked, nil, nil},
		{regexp.MustCompile(`^[A-Za-z0-9+/]{43}=`), masked, func(b rune) bool { return !keyChar(b) }, func(b rune) bool { return !keyChar(b) }},
		{regexp.MustCompile(`\bodk_[A-Za-z0-9._~+/=-]+`), masked, nil, nil},
		{regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+`), "${1} " + masked, nil, nil},
		{regexp.MustCompile(`(?i)^(["']?(?:[a-z0-9]+[_.-])*(?:passw(?:or)?d|passphrase|passwd|pwd|token|secret|api[_-]?key|access[_-]?key|` +
			`private[_-]?key|key|cookie|authorization)[a-z0-9_.-]*["']?\s*[:=]\s*)` +
			`(?:"[^"\n]*"|'[^'\n]*'|(?:(?:bearer|basic)\s+)?[^\s&,;)}\]]+)`), "${1}" + masked, notAfter(".-"), nil},
	}
)

func (r rule) apply(text string) string {
	if r.after == nil {
		return r.re.ReplaceAllString(text, r.keep)
	}
	var out strings.Builder
	before := rune(-1)
	for i := 0; i < len(text); {
		if r.after(before) {
			if m := r.re.FindStringSubmatchIndex(text[i:]); m != nil {
				next, _ := utf8.DecodeRuneInString(text[i+m[1]:])
				if r.next == nil || i+m[1] == len(text) || r.next(next) {
					out.Write(r.re.ExpandString(nil, r.keep, text[i:], m))
					before, _ = utf8.DecodeLastRuneInString(text[:i+m[1]])
					i += m[1]
					continue
				}
			}
		}
		c, size := utf8.DecodeRuneInString(text[i:])
		out.WriteString(text[i : i+size])
		before, i = c, i+size
	}
	return out.String()
}

// Cut is the first `most` characters of text.
func Cut(text string, most int) string {
	for i := range text {
		if most == 0 {
			return text[:i]
		}
		most--
	}
	return text
}

// Clean removes control characters but keeps line breaks.
func Clean(text string) string {
	return controls.ReplaceAllString(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n"), "")
}

// Mask hides every secret in text and cuts it to one entry's length.
func Mask(text string) string {
	text = Cut(Clean(text), maxText*4)
	for _, r := range rules {
		text = r.apply(text)
	}
	return Cut(text, maxText)
}

// OneLine is Mask without line breaks, at most `most` characters.
func OneLine(text string, most int) string {
	return Cut(strings.TrimSpace(MaskCodes(breaks.ReplaceAllString(Mask(Cut(text, most*2)), " "))), most)
}

// MaskCodes hides the one-time code in a link.
func MaskCodes(text string) string { return codes.ReplaceAllString(text, "${1}"+masked) }
