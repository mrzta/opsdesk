// Package domain gets a certificate that browsers trust, for the name that the owner gave this server, and renews it.
//
// The authority (Let's Encrypt, over ACME) looks for its proof at port 443 (TLS-ALPN-01, RFC 8737), so no other port has to be open, and that port
// shows a certificate only to who asks for the name. The server's own certificate stays at the port of the page: the apps know that one, and no other.
package domain

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/mrzta/opsdesk/internal/jsonstate"
	"github.com/mrzta/opsdesk/internal/logs"
)

// LetsEncrypt is where it asks when nothing else is set.
const LetsEncrypt = acme.LetsEncryptURL

const (
	triesAnHour = 4 // Let's Encrypt lets five an hour fail, and then refuses all of them
	atMost      = 3 * time.Minute
	way         = "tls-alpn-01"
)

// pauses are after so many failures in a row.
var pauses = []time.Duration{15 * time.Minute, 15 * time.Minute, time.Hour, 3 * time.Hour, 12 * time.Hour}

// Keeper has the certificate of one name. The one of a server without a name, or none at all, does nothing.
type Keeper struct {
	name, authority, dir string
	http                 *http.Client   // nil: the usual one
	roots                *x509.CertPool // nil: those of this machine

	mu      sync.Mutex
	cert    *tls.Certificate
	trusted bool
	proof   *tls.Certificate // what the authority looks for, while it does
	busy    bool
	note    note
	again   chan struct{}
}

// note is what a new start must not forget, and what the installer reads.
type note struct {
	Name      string  `json:"name"`
	Authority string  `json:"authority"`
	Tried     []int64 `json:"tried"`  // in the last hour
	Failed    int     `json:"failed"` // in a row
	Problem   string  `json:"problem"`
	Closed    bool    `json:"closed"` // port 443 is not ours
}

// State is how it goes, for the page and the installer.
type State struct {
	Name    string `json:"name"`
	URL     string `json:"url"`   // where browsers trust this server; "" when they do not
	Until   int64  `json:"until"` // the end of the certificate, or 0
	Problem string `json:"problem"`
	Busy    bool   `json:"busy"`
	Next    int64  `json:"next"` // the next try, after a problem
}

// New reads what is there. The folder is only made when there is something to keep.
func New(name, authority, dir string) *Keeper {
	k := &Keeper{name: name, authority: authority, dir: dir, again: make(chan struct{}, 1)}
	if name != "" {
		k.read()
	}
	return k
}

func (k *Keeper) noteFile() string { return filepath.Join(k.dir, "domain.json") }
func (k *Keeper) certFile() string { return filepath.Join(k.dir, "cert.pem") } // with its key, so that the two always fit
func (k *Keeper) keyFile() string  { return filepath.Join(k.dir, "account.pem") }

func (k *Keeper) read() {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, _ = jsonstate.ReadJSON(k.noteFile(), &k.note) // it logs what is wrong
	if k.note.Name != k.name || k.note.Authority != k.authority {
		k.note = note{Name: k.name, Authority: k.authority}
		return // a certificate for another name, or from another authority
	}
	if pair, err := tls.LoadX509KeyPair(k.certFile(), k.certFile()); err == nil && pair.Leaf.VerifyHostname(k.name) == nil {
		k.use(&pair)
	}
}

// use takes a certificate that fits the name. It is the address of this server only when a browser would trust it: one of a test authority is not.
func (k *Keeper) use(pair *tls.Certificate) {
	between := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			between.AddCert(c)
		}
	}
	_, err := pair.Leaf.Verify(x509.VerifyOptions{DNSName: k.name, Intermediates: between, Roots: k.roots, CurrentTime: pair.Leaf.NotBefore.Add(time.Second)})
	k.cert, k.trusted = pair, err == nil
}

// save writes the note. When that fails only a new start knows less.
func (k *Keeper) save() {
	if err := jsonstate.WriteJSON(k.noteFile(), k.note); err != nil {
		log.Printf("WARNING the state of the certificate was not saved: %v", err)
	}
}

// URL is this server's address with its name, while browsers trust it there, or "".
func (k *Keeper) URL() string {
	if k == nil {
		return ""
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.url(time.Now())
}

// Leads is that address while nothing says that the name goes somewhere else now, so that a browser can be sent there.
func (k *Keeper) Leads() string {
	if k == nil {
		return ""
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.note.Failed > 0 {
		return ""
	}
	return k.url(time.Now())
}

func (k *Keeper) url(now time.Time) string {
	if k.cert == nil || !k.trusted || k.note.Closed || !now.Before(k.cert.Leaf.NotAfter) {
		return ""
	}
	return "https://" + k.name
}

const taken = "Another program on this server has port 443, so nobody gets to this server by its name. Stop that program, and then run the line again that installed OpsDesk."

// State is how it goes now.
func (k *Keeper) State() State {
	if k == nil || k.name == "" {
		return State{}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	now := time.Now()
	s := State{Name: k.name, URL: k.url(now), Problem: k.note.Problem, Busy: k.busy}
	switch {
	case k.note.Closed:
		s.Problem = taken
	case k.cert != nil && !k.trusted && s.Problem == "":
		s.Problem = "The certificate is from an authority that browsers do not trust, as for a test."
	}
	if k.cert != nil {
		s.Until = k.cert.Leaf.NotAfter.Unix()
	}
	if k.note.Failed > 0 && !k.note.Closed {
		s.Next = now.Add(k.wait(now)).Unix()
	}
	return s
}

// Ending is the end of a certificate that should have been renewed long ago, or 0. The authority itself does not write to anybody about that.
func (k *Keeper) Ending() int64 {
	if k == nil {
		return 0
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cert == nil || !k.trusted {
		return 0
	}
	from, end := k.cert.Leaf.NotBefore, k.cert.Leaf.NotAfter
	if time.Now().Before(end.Add(-end.Sub(from) / 6)) {
		return 0
	}
	return end.Unix()
}

// wait is how long until the next try: with a third of the certificate's time left, and not too often when it fails.
func (k *Keeper) wait(now time.Time) time.Duration {
	at := k.due()
	later := func(t time.Time) {
		if t.After(at) {
			at = t
		}
	}
	if n := len(k.note.Tried); n > 0 && k.note.Failed > 0 && k.note.Tried[n-1] <= now.Unix() { // else the clock was wrong then
		later(time.Unix(k.note.Tried[n-1], 0).Add(pauses[min(k.note.Failed, len(pauses))-1]))
	}
	later(k.free(now))
	return max(0, at.Sub(now))
}

// due is when the certificate should be renewed: long ago, when there is none.
func (k *Keeper) due() time.Time {
	if k.cert == nil {
		return time.Time{}
	}
	from, end := k.cert.Leaf.NotBefore, k.cert.Leaf.NotAfter
	return end.Add(-end.Sub(from) / 3)
}

// free is when there may be another try at all.
func (k *Keeper) free(now time.Time) time.Time {
	recent := slices.DeleteFunc(slices.Clone(k.note.Tried), func(t int64) bool { return t > now.Unix() || now.Unix()-t >= 3600 })
	if len(recent) < triesAnHour {
		return now
	}
	return time.Unix(recent[len(recent)-triesAnHour], 0).Add(time.Hour)
}

// Opened says whether this server has port 443.
func (k *Keeper) Opened(is bool) {
	if k == nil || k.name == "" {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.note.Closed = !is
	k.note.Failed = 0 // whoever starts the server again may have changed what was wrong
	if is && k.wait(time.Now()) == 0 {
		k.note.Problem = "" // it asks at once
	}
	k.save()
}

// Again asks now, or says how many minutes that has to wait, or why it is of no use. With a certificate that is good for long there is nothing to ask.
func (k *Keeper) Again() (minutes int, problem string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := time.Now()
	if k.note.Closed {
		return 0, taken
	}
	if now.Before(k.due()) {
		return 0, ""
	}
	if wait := k.free(now).Sub(now); wait > 0 {
		return int(wait/time.Minute) + 1, ""
	}
	if !k.busy {
		select {
		case k.again <- struct{}{}:
		default:
		}
	}
	return 0, ""
}

// Run gets the certificate and renews it, until it is told to stop.
func (k *Keeper) Run(ctx context.Context) {
	if k == nil || k.name == "" || k.closed() {
		return
	}
	for {
		k.mu.Lock()
		wait := k.wait(time.Now())
		k.mu.Unlock()
		// A clock that was wrong, or a machine that slept: look at least every hour.
		t := time.NewTimer(min(wait, time.Hour))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-k.again:
			t.Stop()
			k.mu.Lock()
			done := time.Now().Before(k.due()) // it came just before the other one was asked
			k.mu.Unlock()
			if done {
				continue
			}
		case <-t.C:
			if wait > time.Hour {
				continue
			}
		}
		k.try(ctx)
	}
}

func (k *Keeper) closed() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.note.Closed
}

func (k *Keeper) try(ctx context.Context) {
	k.mu.Lock()
	now := time.Now().Unix()
	k.busy = true
	k.note.Tried = append(slices.DeleteFunc(k.note.Tried, func(t int64) bool { return t > now || now-t >= 3600 }), now)
	k.save()
	k.mu.Unlock()

	short, cancel := context.WithTimeout(ctx, atMost)
	defer cancel()
	pair, err := k.order(short)

	k.mu.Lock()
	defer k.mu.Unlock()
	k.busy, k.proof = false, nil
	if ctx.Err() != nil { // the server stops: that says nothing about the name
		return
	}
	if err != nil {
		k.note.Failed++
		k.note.Problem = Why(err, k.name)
		log.Printf("WARNING no certificate for %s: %v", k.name, err)
	} else {
		if err := k.keep(pair); err != nil { // it is good until this server starts again, which is better than asking for more of them
			log.Printf("WARNING the certificate for %s was not saved: %v", k.name, err)
		}
		k.note.Failed, k.note.Problem = 0, ""
		k.use(pair)
		logs.Notice("%s has a certificate until %s", k.name, pair.Leaf.NotAfter.UTC().Format(time.DateOnly))
	}
	k.save()
}

// order is one try, from the account to the certificate.
func (k *Keeper) order(ctx context.Context) (*tls.Certificate, error) {
	account, err := k.account()
	if err != nil {
		return nil, err
	}
	c := &acme.Client{Key: account, DirectoryURL: k.authority, HTTPClient: k.http, UserAgent: "OpsDesk", RetryBackoff: backoff}
	// No mail address goes there: that is the owner's to give, and nothing needs it.
	if _, err := c.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, err
	}
	order, err := c.AuthorizeOrder(ctx, acme.DomainIDs(k.name))
	if err != nil {
		return nil, err
	}
	for _, at := range order.AuthzURLs {
		if err := k.prove(ctx, c, at); err != nil {
			return nil, err
		}
	}
	if order, err = c.WaitOrder(ctx, order.URI); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	request, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{k.name}}, key)
	if err != nil {
		return nil, err
	}
	chain, _, err := c.CreateCertFromOrder(ctx, order, request, true)
	if err != nil {
		return nil, err
	}
	pair := &tls.Certificate{Certificate: chain, PrivateKey: key}
	if len(chain) == 0 {
		return nil, errors.New("the authority gave nothing")
	}
	if pair.Leaf, err = x509.ParseCertificate(chain[0]); err != nil {
		return nil, err
	}
	if public, ok := pair.Leaf.PublicKey.(*ecdsa.PublicKey); !ok || !public.Equal(key.Public()) || pair.Leaf.VerifyHostname(k.name) != nil {
		return nil, errors.New("the authority gave a certificate of somebody else")
	}
	return pair, nil
}

// prove shows the authority that the name leads here.
func (k *Keeper) prove(ctx context.Context, c *acme.Client, at string) error {
	z, err := c.GetAuthorization(ctx, at)
	if err != nil || z.Status == acme.StatusValid {
		return err
	}
	i := slices.IndexFunc(z.Challenges, func(ch *acme.Challenge) bool { return ch.Type == way })
	if i < 0 {
		return fmt.Errorf("the authority does not offer %s", way)
	}
	proof, err := c.TLSALPN01ChallengeCert(z.Challenges[i].Token, k.name)
	if err != nil {
		return err
	}
	k.mu.Lock()
	k.proof = &proof
	k.mu.Unlock()
	if _, err = c.Accept(ctx, z.Challenges[i]); err != nil {
		return err
	}
	_, err = c.WaitAuthorization(ctx, z.URI)
	return err
}

// backoff tries again a few times what the authority could not do, but not what it does not want.
func backoff(n int, _ *http.Request, res *http.Response) time.Duration {
	if n > 4 || res.StatusCode == http.StatusTooManyRequests {
		return -1
	}
	return time.Duration(n) * time.Second
}

// account is the key by which the authority knows this server. It is made here and never leaves it.
func (k *Keeper) account() (*ecdsa.PrivateKey, error) {
	text, err := os.ReadFile(k.keyFile())
	if err == nil {
		if block, _ := pem.Decode(text); block != nil {
			if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				if known, ok := key.(*ecdsa.PrivateKey); ok {
					return known, nil
				}
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return key, jsonstate.Write(k.keyFile(), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func (k *Keeper) keep(pair *tls.Certificate) error {
	der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return err
	}
	text := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	for _, c := range pair.Certificate {
		text = append(text, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
	}
	return jsonstate.Write(k.certFile(), text)
}

// TLS is for port 443. Who asks for no name, or for another one, sees no certificate and so does not learn what this server is.
func (k *Keeper) TLS(base *tls.Config) *tls.Config {
	c := base.Clone()
	c.NextProtos = []string{"h2", "http/1.1", acme.ALPNProto}
	c.GetCertificate = k.certificate
	return c
}

func (k *Keeper) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	found := k.cert
	if slices.Equal(hello.SupportedProtos, []string{acme.ALPNProto}) {
		found = k.proof
	}
	if found == nil || !strings.EqualFold(strings.TrimSuffix(hello.ServerName, "."), k.name) {
		return nil, errors.New("no certificate for that name")
	}
	return found, nil
}

// Why says what to do about it.
func Why(err error, name string) string {
	var refused *acme.AuthorizationError
	var said *acme.Error
	if errors.As(err, &refused) && len(refused.Errors) > 0 {
		errors.As(refused.Errors[0], &said)
	} else {
		errors.As(err, &said)
	}
	if said == nil {
		return "Let's Encrypt did not answer, or not in time. OpsDesk tries again by itself. (" + logs.OneLine(err.Error(), 200) + ")"
	}
	text := ""
	switch kind := said.ProblemType[strings.LastIndexByte(said.ProblemType, ':')+1:]; kind {
	case "dns":
		text = "The name " + name + " does not lead to a server yet. Make an A record for it with this server's address, at the company where you have the name. It can take an hour to work."
	case "connection":
		text = "Nobody answers at " + name + ", port 443. Let TCP 443 in at the firewall of your hosting company, or forward it to this server in your router. Is that done? Then the name leads to another address."
	case "tls", "unauthorized":
		text = "Something else answers at " + name + ", port 443. The name has to lead straight to this server, with no proxy in between."
	case "caa":
		text = "The CAA record of " + name + " does not allow Let's Encrypt. Add letsencrypt.org to it, at the company where you have the name."
	case "rateLimited":
		text = "Let's Encrypt wants a pause before it gives another certificate. OpsDesk tries again by itself."
	default:
		text = "Let's Encrypt gave no certificate for " + name + "."
	}
	return text + " (Let's Encrypt says: " + logs.OneLine(said.Detail, 300) + ")"
}
