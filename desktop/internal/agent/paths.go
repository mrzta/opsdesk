package agent

import (
	"errors"
	"strings"
	"unicode"
)

var errPath = errors.New(`Give a full path with a drive letter, like C:\Users\me\file.txt.`)

// CleanPath accepts only an ordinary absolute path on a drive letter and returns it with
// single backslashes. Network and device-namespace paths, device names, alternate streams,
// "..", and names Windows would silently change (ending in a dot or space) are refused.
func CleanPath(p string) (string, error) {
	if len(p) < 3 || len(p) > 4000 {
		return "", errPath
	}
	d := p[0] | 0x20
	if d < 'a' || d > 'z' || p[1] != ':' || (p[2] != '\\' && p[2] != '/') {
		return "", errPath
	}
	var parts []string
	for _, part := range strings.FieldsFunc(p[3:], func(r rune) bool { return r == '\\' || r == '/' }) {
		if part == "." {
			continue
		}
		if part == ".." {
			return "", errors.New(`".." is not allowed in a path.`)
		}
		if strings.IndexFunc(part, func(r rune) bool { return unicode.IsControl(r) || strings.ContainsRune(`<>:"|?*`, r) || r == '\uFFFD' }) >= 0 {
			return "", errors.New("The path has a character Windows does not allow in a name.")
		}
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return "", errors.New("A name in the path ends with a dot or a space.")
		}
		if isDeviceName(part) {
			return "", errors.New("The path uses a reserved Windows device name.")
		}
		parts = append(parts, part)
	}
	return strings.ToUpper(p[:1]) + `:\` + strings.Join(parts, `\`), nil
}

func isDeviceName(name string) bool {
	base, _, _ := strings.Cut(name, ".")
	base = strings.ToUpper(strings.TrimRight(base, " "))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$":
		return true
	}
	if !strings.HasPrefix(base, "COM") && !strings.HasPrefix(base, "LPT") {
		return false
	}
	switch base[3:] {
	case "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
		return true
	}
	return false
}

func isRoot(clean string) bool { return len(clean) == 3 }

// parent of a cleaned path; the parent of a root is the root.
func parent(clean string) string {
	i := strings.LastIndexByte(clean, '\\')
	if i <= 2 {
		return clean[:3]
	}
	return clean[:i]
}
