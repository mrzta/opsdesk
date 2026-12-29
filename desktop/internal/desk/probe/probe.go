// Package probe asks a server once whether it looks like OpsDesk, with normal certificate
// checks, and turns failures into clear words for the start page.
package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"wintray/brand"
)

// Timeout is how long one check may take.
const Timeout = 10 * time.Second

var notOpsDesk = "There is no " + brand.This.Name + " server at that address."

// Kind is why a server address is not usable.
type Kind int

const (
	NoAnswer Kind = iota + 1
	NameNotFound
	BadCertificate
	NotOpsDesk
)

// Failure is a clear reason shown on the start page, and the technical detail for the log.
type Failure struct {
	Kind   Kind
	Reason string
	Detail string
}

func (f *Failure) Error() string { return f.Reason }

var errCrossHost = errors.New("redirect to another host")

// Check asks <origin>/login once and reports nil when it answers like OpsDesk. pin is the SHA-256 of a
// certificate that the person accepted for this server: then exactly that one is trusted too.
func Check(ctx context.Context, origin, pin string) *Failure {
	f := check(ctx, origin, nil)
	if f == nil || f.Kind != BadCertificate || pin == "" {
		return f
	}
	return check(ctx, origin, pinned(pin))
}

// OwnCertificate gives the SHA-256 of a certificate that Windows does not trust, when an OpsDesk server
// answers with it: a new server makes its own. "" when there is no such server or the certificate is out of date.
func OwnCertificate(ctx context.Context, origin string) string {
	base, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	host := base.Host
	if base.Port() == "" {
		host = net.JoinHostPort(base.Hostname(), "443")
	}
	// Nothing is sent here: this only looks at the certificate, and the person is asked before it is used.
	d := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, ServerName: base.Hostname()}}
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return ""
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return ""
	}
	sum := sha256.Sum256(certs[0].Raw)
	pin := hex.EncodeToString(sum[:])
	if check(ctx, origin, pinned(pin)) != nil {
		return ""
	}
	return pin
}

// Fingerprint is the SHA-256 of the certificate that answers at origin, or "". Nothing is sent, and it says nothing about who that is.
func Fingerprint(ctx context.Context, origin string) string {
	u, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	at := u.Host
	if u.Port() == "" {
		at = net.JoinHostPort(u.Hostname(), "443")
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: Timeout}, Config: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, ServerName: u.Hostname()}}
	conn, err := d.DialContext(ctx, "tcp", at)
	if err != nil {
		return ""
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return ""
	}
	sum := sha256.Sum256(certs[0].Raw)
	return hex.EncodeToString(sum[:])
}

func pinned(pin string) *http.Transport {
	return &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // the certificate itself is compared instead
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 || !Accepted(s.PeerCertificates[0], pin) {
				return x509.UnknownAuthorityError{}
			}
			return nil
		},
	}}
}

// Accepted says whether this is the certificate with that SHA-256, and still valid today.
func Accepted(cert *x509.Certificate, pin string) bool {
	if cert == nil || pin == "" {
		return false
	}
	sum, now := sha256.Sum256(cert.Raw), time.Now()
	return strings.EqualFold(hex.EncodeToString(sum[:]), strings.ReplaceAll(pin, ":", "")) &&
		!now.Before(cert.NotBefore) && !now.After(cert.NotAfter)
}

func check(ctx context.Context, origin string, transport http.RoundTripper) *Failure {
	base, err := url.Parse(origin)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return &Failure{Kind: NotOpsDesk, Reason: notOpsDesk}
	}
	client := &http.Client{
		Timeout:   Timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 4 {
				return errCrossHost
			}
			if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Host, base.Host) || req.URL.User != nil {
				return errCrossHost
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/login", nil)
	if err != nil {
		return &Failure{Kind: NotOpsDesk, Reason: notOpsDesk}
	}
	req.Header.Set("Accept", "application/json") // the server's web pages may be switched off
	resp, err := client.Do(req)
	if err != nil {
		f := classify(err)
		f.Detail = err.Error()
		return f
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if readErr != nil {
		return &Failure{Kind: NoAnswer, Reason: "The server did not answer. Is the VPN on?", Detail: readErr.Error()}
	}
	if resp.StatusCode != http.StatusOK {
		return &Failure{Kind: NotOpsDesk, Reason: notOpsDesk, Detail: resp.Status}
	}
	text := string(body)
	var answer struct {
		OK      bool   `json:"ok"`
		CSRF    string `json:"csrf"`
		NoAdmin *bool  `json:"no_admin"`
	}
	looksOpsDesk := json.Unmarshal(body, &answer) == nil && answer.OK && answer.CSRF != "" && answer.NoAdmin != nil ||
		strings.Contains(text, "Sign in to OpsDesk") ||
		strings.Contains(text, "Welcome to OpsDesk") ||
		strings.Contains(text, "<title>OpsDesk</title>") ||
		strings.Contains(text, "OpsDesk's interface is not built")
	if !looksOpsDesk {
		return &Failure{Kind: NotOpsDesk, Reason: notOpsDesk, Detail: "the sign-in page is not " + brand.This.Name + "'s"}
	}
	return nil
}

func classify(err error) *Failure {
	var certVerify *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var roots x509.SystemRootsError
	var constraint x509.ConstraintViolationError
	var recordErr tls.RecordHeaderError
	if errors.As(err, &certVerify) || errors.As(err, &unknown) || errors.As(err, &hostname) ||
		errors.As(err, &invalid) || errors.As(err, &roots) || errors.As(err, &constraint) {
		return &Failure{Kind: BadCertificate, Reason: "The server's certificate is not trusted."}
	}
	if errors.As(err, &recordErr) || strings.Contains(err.Error(), "server gave HTTP response to HTTPS client") {
		return &Failure{Kind: NotOpsDesk, Reason: notOpsDesk}
	}
	if errors.Is(err, errCrossHost) {
		return &Failure{Kind: NotOpsDesk, Reason: notOpsDesk}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return &Failure{Kind: NameNotFound, Reason: "The server name could not be found. Check the spelling."}
		}
		return &Failure{Kind: NoAnswer, Reason: "The server did not answer. Is the VPN on?"}
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		var innerDNSErr *net.DNSError
		if errors.As(urlErr.Err, &innerDNSErr) && innerDNSErr.IsNotFound {
			return &Failure{Kind: NameNotFound, Reason: "The server name could not be found. Check the spelling."}
		}
	}
	return &Failure{Kind: NoAnswer, Reason: "The server did not answer. Is the VPN on?"}
}
