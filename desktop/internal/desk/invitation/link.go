package invitation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

	"wintray/internal/desk/address"
	"wintray/internal/desk/probe"
)

// Link is the one-time link itself, https://vpn.example.com:8090/i/<token>. Whoever has the token can use it up.
// Cert is the SHA-256 of the server's own certificate, as the link says it, or "" for a link from before that.
type Link struct{ Origin, Token, Cert string }

// Found is what the server says about a link that still works. One of Person and Device is set.
type Found struct{ Person, Device string }

var (
	// ErrCertificate says that nobody vouches for the server and the link does not either: the links of a server with a certificate of its own name it.
	ErrCertificate = errors.New("This link does not say which server it is for, and nobody vouches for the one that answers, so nothing was sent. " +
		"Update the server, and ask for a new invitation")

	// ErrPosing says that somebody else answers in place of the server that made the link. Nothing was sent there.
	ErrPosing = errors.New("The server that answers is not the one that made this invitation. Someone may be posing as it, so nothing was sent. Ask for a new invitation.")

	errCut   = errors.New("This invitation link is not complete. Copy the whole link again.")
	errNone  = errors.New("The server does not know this invitation. Copy the whole link again, or ask for a new one.")
	errOther = errors.New("The server gave an answer that this app does not know.")
	cert     = regexp.MustCompile(`^cert=([0-9A-Fa-f]{64})$`)
	token    = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)                               // 32 bytes (internal/auth there)
	forWhom  = regexp.MustCompile(`, as <strong>([a-z0-9][a-z0-9._-]{0,31})</strong>`) // the names that a server can give, so that no other text gets into the question
	forWhat  = regexp.MustCompile(`This link gives <strong>([A-Za-z0-9][A-Za-z0-9._-]{0,31})</strong> access`)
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
	if m := cert.FindStringSubmatch(u.Fragment); m != nil {
		l.Cert = strings.ToLower(m[1])
	}
	if l.Token = strings.TrimSuffix(strings.TrimPrefix(u.Path, "/i/"), "/"); !token.MatchString(l.Token) {
		return l, true, errCut
	}
	return l, true, nil
}

// Look asks the server about the link, which does not use it up. pin is the SHA-256 of a certificate that the person agreed to, or "": then
// the link is not sent to a server that nobody vouches for.
func (l Link) Look(ctx context.Context, pin string) (f Found, err error) {
	client := l.client(pin)
	_, f, err = l.look(ctx, client)
	return f, err
}

// Known is Look with what the link itself says about the server. Then nobody has to be asked about the certificate, and no other one will do. It is also the
// pin for all that follows. ErrCertificate: the link says nothing, and nobody vouches for the server.
func (l Link) Known(ctx context.Context) (f Found, pin string, err error) {
	if f, err = l.Look(ctx, l.Cert); l.Cert == "" {
		return f, "", err
	}
	if errors.Is(err, ErrCertificate) { // also one that this PC trusts: a company or a virus scanner can put itself in between with that
		return f, "", ErrPosing
	}
	return f, l.Cert, err
}

var roots *x509.CertPool // nil, but in tests: what this PC trusts

func (l Link) client(pin string) *http.Client {
	conf := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	if pin != "" {
		conf.InsecureSkipVerify = true // the certificate itself is compared instead
		conf.VerifyConnection = func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 || !probe.Accepted(s.PeerCertificates[0], pin) {
				return ErrCertificate
			}
			return nil
		}
	}
	jar, _ := cookiejar.New(nil) // it never fails without options
	return &http.Client{Jar: jar, Timeout: 15 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: conf},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (l Link) look(ctx context.Context, client *http.Client) (body []byte, f Found, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.Origin+"/i/"+l.Token, nil)
	if err != nil {
		return nil, f, errLink
	}
	resp, err := client.Do(req)
	if err != nil {
		var bad *tls.CertificateVerificationError
		if errors.As(err, &bad) || errors.Is(err, ErrCertificate) {
			return nil, f, ErrCertificate
		}
		return nil, f, errors.New("The server did not answer. Check your internet connection and try again.") // err has the token in it
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, f, errNone
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, f, errors.New("Too many tries. Try again in ten minutes.")
	case err != nil || resp.StatusCode != http.StatusOK:
		return nil, f, errOther
	}
	if m := ended.FindSubmatch(body); m != nil {
		return nil, f, errors.New("This invitation has " + string(m[1]) + ". Ask for a new one.")
	}
	if m := forWhom.FindSubmatch(body); m != nil {
		return body, Found{Person: html.UnescapeString(string(m[1]))}, nil
	}
	if m := forWhat.FindSubmatch(body); m != nil {
		return body, Found{Device: html.UnescapeString(string(m[1]))}, nil
	}
	return nil, f, errOther
}

// Opened is what the link gave: the password of a person, or the WireGuard file of a device. It is shown to nobody else, and never logged.
type Opened struct{ Person, Password, Conf string }

var (
	secret   = regexp.MustCompile(`name="csrf" value="([^"<>]{8,200})"`)
	password = regexp.MustCompile(`<dt>Password</dt><dd>([^<]{4,100})</dd>`)
)

// Open uses the link up. After it the link is worth nothing, so the caller has to keep what it gives.
func (l Link) Open(ctx context.Context, pin string) (o Opened, err error) {
	client := l.client(pin)
	page, f, err := l.look(ctx, client)
	if err != nil {
		return o, err
	}
	m := secret.FindSubmatch(page)
	if m == nil {
		return o, errOther
	}
	send := func(method, path, form string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, method, l.Origin+"/i/"+l.Token+path, strings.NewReader(form))
		if err != nil {
			return nil, errLink
		}
		if form != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", l.Origin)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, errors.New("The server did not answer in time. The link may be used up now: if it does not work again, ask for a new one.")
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		if err != nil || resp.StatusCode != http.StatusOK {
			return nil, errOther
		}
		return body, nil
	}
	body, err := send(http.MethodPost, "/open", url.Values{"csrf": {html.UnescapeString(string(m[1]))}}.Encode())
	if err != nil {
		return o, err
	}
	if m := ended.FindSubmatch(body); m != nil {
		return o, errors.New("This invitation has " + string(m[1]) + ". Ask for a new one.")
	}
	if f.Person != "" {
		m := password.FindSubmatch(body)
		if m == nil {
			return o, errOther
		}
		return Opened{Person: f.Person, Password: html.UnescapeString(string(m[1]))}, nil
	}
	conf, err := send(http.MethodGet, "/download", "")
	return Opened{Conf: string(conf)}, err
}
