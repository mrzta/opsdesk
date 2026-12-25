package bridge

import (
	"net/url"
	"strings"

	"wintray/internal/desk/nav"
)

// AllowedSource reports whether a message comes from the configured server's exact https
// origin and from a page under /desktop/. Sign-in and every other page are refused.
func AllowedSource(origin, source string) bool {
	if origin == "" || !nav.SameOrigin(origin, source) {
		return false
	}
	u, err := url.Parse(source)
	if err != nil || u.User != nil || u.Scheme != "https" || u.Host == "" {
		return false
	}
	if !strings.HasPrefix(u.Path, "/desktop/") {
		return false
	}
	for _, seg := range strings.Split(strings.TrimPrefix(u.Path, "/desktop/"), "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return !strings.ContainsAny(u.Path, "\\\x00")
}
