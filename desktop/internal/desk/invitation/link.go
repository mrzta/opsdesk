package invitation

import (
	"context"
	"crypto/tls"
	"errors"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"wintray/internal/desk/address"
	"wintray/internal/desk/probe"
)

// Link is the one-time link itself, https://vpn.example.com:8090/i/<token>. Whoever has the token can use it up.
type Link struct{ Origin, Token string }

// Found is what the server says about a link that still works. One of Person and Device is set.
type Found struct{ Person, Device string }

var (
	// ErrCertificate says that nobody vouches for the server. A new server makes its own certificate, so the person is asked.
	ErrCertificate = errors.New("the certificate of the server is not trusted")

	errCut   = errors.New("This invitation link is not complete. Copy the whole link again.")
	errNone  = errors.New("The server does not know this invitation. Copy the whole link again, or ask for a new one.")
	errOther = errors.New("The server gave an answer that this app does not know.")
	token    = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`) // 32 bytes (internal/auth there)
	forWhom  = regexp.MustCompile(`, as <strong>([^<]{1,100})</strong>`)
	forWhat  = regexp.MustCompile(`This link gives <strong>([^<]{1,100})</strong> access`)
	ended    = regexp.MustCompile(`This link has (already been used|expired|been revoked)\.`)
)

// ReadLink takes such a link apart. ok: it is meant to be one, also when err says what is wrong with it.
func ReadLink(text string) (l Link, ok bool, err error) {
	whole := strings.Join(strings.Fields(text), "") // a mail can break it into lines
	u, err := url.Parse(whole)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || !strings.HasPrefix(u.Path, "/i/") {
		return l, false, nil
	}
	if u.User != nil || u.RawQuery != "" {
		return l, true, errLink
	}
	if l.Origin, err = address.Parse("https://" + u.Host); err != nil {
		return l, true, err
	}
	if l.Token = strings.TrimSuffix(strings.TrimPrefix(u.Path, "/i/"), "/"); !token.MatchString(l.Token) {
		return l, true, errCut
	}
	return l, true, nil
}

// Look asks the server about the link, which does not use it up. pin is the SHA-256 of a certificate that the person agreed to, or "": then
// the link is not sent to a server that nobody vouches for.
func (l Link) Look(ctx context.Context, pin string) (f Found, err error) {
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if pin != "" {
		conf.InsecureSkipVerify = true // the certificate itself is compared instead
		conf.VerifyConnection = func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 || !probe.Accepted(s.PeerCertificates[0], pin) {
				return ErrCertificate
			}
			return nil
		}
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: conf},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.Origin+"/i/"+l.Token, nil)
	if err != nil {
		return f, errLink
	}
	resp, err := client.Do(req)
	if err != nil {
		var bad *tls.CertificateVerificationError
		if errors.As(err, &bad) || errors.Is(err, ErrCertificate) {
			return f, ErrCertificate
		}
		return f, errors.New("The server did not answer. Check your internet connection and try again.") // err has the token in it
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return f, errNone
	case resp.StatusCode == http.StatusTooManyRequests:
		return f, errors.New("Too many tries. Try again in ten minutes.")
	case err != nil || resp.StatusCode != http.StatusOK:
		return f, errOther
	}
	if m := ended.FindSubmatch(body); m != nil {
		return f, errors.New("This invitation has " + string(m[1]) + ". Ask for a new one.")
	}
	if m := forWhom.FindSubmatch(body); m != nil {
		return Found{Person: html.UnescapeString(string(m[1]))}, nil
	}
	if m := forWhat.FindSubmatch(body); m != nil {
		return Found{Device: html.UnescapeString(string(m[1]))}, nil
	}
	return f, errOther
}
