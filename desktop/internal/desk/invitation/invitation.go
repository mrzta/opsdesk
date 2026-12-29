// Package invitation reads the link that opens the app from the page of an invitation: opsdesk://join?server=vpn.example.com&name=anna.
// Anybody can make such a link, and other programs can see it. So it never has a password, it only fills in what a person could type, and
// the app asks no server before the person at this PC says so. The server makes it (internal/server/invite_routes.go).
package invitation

import (
	"errors"
	"net/url"
	"regexp"
	"strings"

	"wintray/internal/desk/address"
)

// Scheme is what the links start with.
const Scheme = "opsdesk"

var (
	errLink = errors.New("This invitation link is not valid. Type the server and the name from the page of your invitation.")
	person  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`) // as the server has them (internal/people there)
)

// Is reports whether the text is meant to be such a link.
func Is(text string) bool {
	scheme, _, ok := strings.Cut(strings.TrimSpace(text), ":")
	return ok && strings.EqualFold(scheme, Scheme)
}

// Parse gives the server, as the login page takes it, and the name of the person.
func Parse(link string) (server, name string, err error) {
	link = strings.TrimSpace(link)
	if len(link) > 500 || !Is(link) {
		return "", "", errLink
	}
	u, err := url.Parse(link)
	if err != nil || u.Host != "join" || u.User != nil || u.Path != "" && u.Path != "/" || u.Fragment != "" {
		return "", "", errLink
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q) != 2 || len(q["server"]) != 1 || len(q["name"]) != 1 || !person.MatchString(q.Get("name")) {
		return "", "", errLink
	}
	at, err := address.Parse(q.Get("server"))
	if err != nil {
		return "", "", errLink
	}
	return strings.TrimPrefix(at, "https://"), q.Get("name"), nil
}
