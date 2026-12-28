// Package link reads the one link that a new server's installer shows:
//
//	https://<address>:8090/setup?token=<one time>#<OPSDESK1 code, or cert=<SHA-256>>
//
// It opens in a browser too. What is after the # never leaves the PC: it is how the app knows the
// certificate the server made for itself. docker/install.sh makes the link.
package link

import (
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"

	"wintray/internal/desk/address"
	"wintray/internal/vpn/wire"
)

// Link is what the link says. Cert and Code can be empty: the server's own log shows a link without them.
type Link struct {
	Origin string // https://host:port
	Token  string // creates the first account, once
	Cert   string // SHA-256 of the server's certificate
	Code   string // the VPN of this PC, see wire.ParseCode
}

var (
	token       = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)
	fingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)
	errCut      = errors.New("The link is not complete. Copy all of it, from https:// to the end.")
)

func clean(s string) string { return strings.Join(strings.Fields(s), "") } // a terminal can break it into lines

// Is says whether a pasted text is such a link, whole or not.
func Is(s string) bool {
	s = clean(s)
	return !wire.IsCode(s) && strings.Contains(s, "/setup?token=")
}

// Parse reads the link.
func Parse(s string) (Link, error) {
	u, err := url.Parse(clean(s))
	if err != nil || u.Path != "/setup" || u.User != nil {
		return Link{}, errCut
	}
	l := Link{Token: u.Query().Get("token")}
	if l.Origin, err = address.Parse(u.Scheme + "://" + u.Host); err != nil {
		return Link{}, err
	}
	if !token.MatchString(l.Token) {
		return Link{}, errCut
	}
	switch cert, ok := strings.CutPrefix(u.Fragment, "cert="); {
	case ok:
		if l.Cert = strings.ToLower(cert); !fingerprint.MatchString(l.Cert) {
			return Link{}, errCut
		}
	case wire.IsCode(u.Fragment):
		if _, _, _, l.Cert, err = wire.ParseCode(u.Fragment); err != nil {
			return Link{}, errCut
		}
		l.Code = u.Fragment
	case u.Fragment != "":
		return Link{}, errCut
	}
	return l, nil
}

// OnlyThere says whether the link's address means the server itself, so that it opens nowhere else.
func (l Link) OnlyThere() bool {
	u, err := url.Parse(l.Origin)
	if err != nil {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
}
