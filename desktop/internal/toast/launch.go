package toast

import (
	"net/url"
	"strings"
)

const (
	maxLaunch = 300
	maxPlace  = 128
	home      = "#/"
)

// ParseLaunch reads the address Windows starts the program with. Anyone can make such an
// address (a web page too), so only known places that change nothing get through.
func ParseLaunch(arg string, scheme string) (open string, ok bool) {
	prefix := scheme + ":open?to="
	if scheme == "" || len(arg) > maxLaunch || len(arg) < len(prefix) || !strings.EqualFold(arg[:len(prefix)], prefix) {
		return "", false
	}
	raw := arg[len(prefix):]
	// Ours are always fully escaped, so anything that could start another part is refused.
	if strings.ContainsAny(raw, "&#?=/ \"'\\+") {
		return "", false
	}
	place, err := url.QueryUnescape(raw)
	if err != nil || !knownPlace(place) {
		return "", false
	}
	return place, true
}

func knownPlace(p string) bool {
	if p == "#/pc" {
		return true
	}
	if p == home {
		return true
	}
	id, ok := strings.CutPrefix(p, "#/m/")
	if !ok || id == "" || len(id) > maxPlace || strings.Trim(id, ".") == "" {
		return false
	}
	return strings.IndexFunc(id, func(r rune) bool { return !idRune(r) }) < 0
}

// address is what a click on a note or button calls. An unknown place opens the start page,
// because a click that does nothing looks broken.
func address(scheme, place string) string {
	if !knownPlace(place) {
		place = home
	}
	return scheme + ":open?to=" + url.QueryEscape(place)
}
