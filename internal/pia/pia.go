// Package pia signs in to Private Internet Access, lists its places and registers a key there: the same calls as
// PIA's own scripts (github.com/pia-foss/manual-connections, MIT), with nothing of theirs installed. PIA is told
// the account, the place and a public key; ca.crt is PIA's own authority, which signs its VPN servers.
package pia

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed" // ca.crt
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	tokenURL   = "https://www.privateinternetaccess.com/api/client/v2/token" //nolint:gosec // an address
	placesURL  = "https://serverlist.piaservers.net/vpninfo/servers/v7"
	addKeyPort = "1337"
	keepPlaces = time.Hour
	keepPass   = 23 * time.Hour  // it is good for a day
	refusedFor = 5 * time.Minute // the same account is not tried again
	silentFor  = 10 * time.Second
)

//go:embed ca.crt
var ca []byte

// Error is what went wrong, in plain words. Refused: trying again with the same account will not help.
type Error struct {
	Text    string
	Refused bool
}

func (e *Error) Error() string { return e.Text }

func problem(text string) *Error { return &Error{Text: text} }

var notTaken = problem("Private Internet Access did not accept the connection.")

// Server is one WireGuard server.
type Server struct {
	IP string `json:"ip"`
	CN string `json:"cn"`
}

// Place is where one can go out.
type Place struct {
	ID, Name, Country string
	Servers           []Server
}

// Link is what a connection to a server needs besides the private key.
type Link struct {
	Pub, Endpoint, Address, Ask, Place string
}

// Client remembers the places for an hour, and an account's pass for a day.
type Client struct {
	mu         sync.Mutex
	places     []Place
	at, silent time.Time // when they came; when they did not

	signing sync.Mutex // one sign-in at a time, whoever asks
	passes  map[account]pass
}

type account struct{ user, password string }

// pass is what a sign-in gave: also when that was a refusal.
type pass struct {
	text      string
	err       error
	at, until time.Time
}

func ask(ctx context.Context, address string, form url.Values) ([]byte, int, error) {
	ctx, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	method, body := http.MethodGet, io.Reader(nil)
	if form != nil {
		method, body = http.MethodPost, strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, address, body)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "wireguard-client")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return data, resp.StatusCode, err
}

func readPlaces(data []byte) ([]Place, error) {
	first, _, _ := bytes.Cut(data, []byte("\n")) // a signature follows
	var got struct {
		Regions []struct {
			ID, Name, Country string
			Offline           bool
			Servers           struct{ WG []Server }
		}
	}
	if err := json.Unmarshal(first, &got); err != nil {
		return nil, err
	}
	var out []Place
	for _, r := range got.Regions {
		if !r.Offline && len(r.Servers.WG) > 0 {
			out = append(out, Place{r.ID, r.Name, r.Country, r.Servers.WG})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no places")
	}
	slices.SortStableFunc(out, func(a, b Place) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

// Places are those with a WireGuard server that is up.
func (c *Client) Places(ctx context.Context) ([]Place, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.places) > 0 && time.Since(c.at) < keepPlaces {
		return c.places, nil
	}
	if time.Since(c.silent) >= silentFor {
		data, status, err := ask(ctx, placesURL, nil)
		var found []Place
		if err == nil && status == http.StatusOK {
			found, err = readPlaces(data)
		}
		if err == nil && status == http.StatusOK {
			c.places, c.at = found, time.Now()
			return found, nil
		}
		c.silent = time.Now()
	}
	if len(c.places) > 0 {
		return c.places, nil
	}
	return nil, problem("Private Internet Access did not answer. Try again in a minute.")
}

// pass is the pass of an account. A device that has no more than the VPN can cause a sign-in, so there is one at most
// at a time and one a day, and what went wrong is not tried again at once. old is a pass that is no longer taken.
func (c *Client) pass(ctx context.Context, user, password, old string) (string, error) {
	c.signing.Lock()
	defer c.signing.Unlock()
	who, now := account{user, password}, time.Now()
	known := c.passes[who]
	if now.Before(known.until) && (old == "" || known.text != old || now.Sub(known.at) < refusedFor) {
		return known.text, known.err
	}
	text, err := signIn(context.WithoutCancel(ctx), user, password) // it is not only for who asked first
	made := pass{text: text, err: err, at: time.Now()}
	var why *Error
	switch {
	case err == nil:
		made.until = made.at.Add(keepPass)
	case errors.As(err, &why) && why.Refused, errors.Is(err, tooMany):
		made.until = made.at.Add(refusedFor)
	default:
		made.until = made.at.Add(silentFor)
	}
	if c.passes == nil {
		c.passes = map[account]pass{}
	}
	maps.DeleteFunc(c.passes, func(_ account, p pass) bool { return !now.Before(p.until) })
	c.passes[who] = made
	return text, err
}

var tooMany = problem("Private Internet Access says: too many tries. Wait a few minutes.")

// signIn is a pass for a day. The password goes to PIA only, in the body of the request.
func signIn(ctx context.Context, user, password string) (string, error) {
	data, status, err := ask(ctx, tokenURL, url.Values{"username": {user}, "password": {password}})
	switch {
	case err != nil:
		return "", problem("Private Internet Access did not answer. Try again in a minute.")
	case status == 401 || status == 403:
		return "", &Error{"Private Internet Access refused this username or password.", true}
	case status == 429:
		return "", tooMany
	case status >= 400:
		return "", problem(fmt.Sprintf("Private Internet Access answered with an error (%d).", status))
	}
	var got struct{ Token string }
	if json.Unmarshal(data, &got) != nil {
		return "", problem("Private Internet Access did not answer. Try again in a minute.")
	}
	if got.Token == "" {
		return "", &Error{"Private Internet Access refused this username or password.", true}
	}
	return got.Token, nil
}

// register makes a key known to one server. Its certificate must be for its own name and from PIA's authority.
func register(ctx context.Context, server Server, pass, publicKey string) (Link, error) {
	silent := problem("That Private Internet Access server did not answer.")
	trusted := x509.NewCertPool()
	if !trusted.AppendCertsFromPEM(ca) {
		return Link{}, errors.New("PIA's certificate is not readable")
	}
	web := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: trusted, MinVersion: tls.VersionTLS12, VerifyConnection: named(server.CN, trusted), InsecureSkipVerify: true}, //nolint:gosec // VerifyConnection checks it
		DisableKeepAlives: true,
	}}
	at := url.URL{Scheme: "https", Host: net.JoinHostPort(server.IP, addKeyPort), Path: "/addKey",
		RawQuery: url.Values{"pt": {pass}, "pubkey": {publicKey}}.Encode()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, at.String(), nil)
	if err != nil {
		return Link{}, silent
	}
	resp, err := web.Do(req)
	if err != nil { // not logged: its text holds the address with the pass in it
		return Link{}, silent
	}
	defer resp.Body.Close()
	return readLink(io.LimitReader(resp.Body, 65536), server.IP)
}

// named checks a certificate as usual, with one addition: PIA's servers have their name only in the old
// "common name" field, which Go no longer looks at by itself.
func named(name string, trusted *x509.CertPool) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		cert, between := state.PeerCertificates[0], x509.NewCertPool()
		for _, c := range state.PeerCertificates[1:] {
			between.AddCert(c)
		}
		if _, err := cert.Verify(x509.VerifyOptions{Roots: trusted, Intermediates: between}); err != nil {
			return err
		}
		if len(cert.DNSNames) == 0 && name != "" && strings.EqualFold(cert.Subject.CommonName, name) {
			return nil
		}
		return cert.VerifyHostname(name)
	}
}

func readLink(answer io.Reader, ip string) (Link, error) {
	var got struct {
		Status     string
		ServerKey  string   `json:"server_key"`
		ServerPort int      `json:"server_port"`
		PeerIP     string   `json:"peer_ip"`
		DNS        []string `json:"dns_servers"`
	}
	if json.NewDecoder(answer).Decode(&got) != nil {
		return Link{}, problem("That Private Internet Access server did not answer.")
	}
	if got.Status != "OK" {
		return Link{}, notTaken
	}
	if got.ServerKey == "" || got.ServerPort == 0 || got.PeerIP == "" {
		return Link{}, problem("That Private Internet Access server did not answer.")
	}
	dns := "1.1.1.1"
	if len(got.DNS) > 0 {
		dns = got.DNS[0]
	}
	return Link{Pub: got.ServerKey, Endpoint: net.JoinHostPort(ip, strconv.Itoa(got.ServerPort)), Address: got.PeerIP, Ask: dns}, nil
}

// Connect signs in and registers at the first server of the place that answers; the order differs each time.
func (c *Client) Connect(ctx context.Context, user, password, place, publicKey string) (Link, error) {
	all, err := c.Places(ctx)
	if err != nil {
		return Link{}, err
	}
	i := slices.IndexFunc(all, func(p Place) bool { return p.ID == place })
	if i < 0 {
		return Link{}, problem("That place is not available now. Choose another one.")
	}
	pass, err := c.pass(ctx, user, password, "")
	if err != nil {
		return Link{}, err
	}
	link, err := connect(ctx, all[i], pass, publicKey)
	if errors.Is(err, notTaken) { // a pass can end before its day
		if newer, failed := c.pass(ctx, user, password, pass); failed == nil && newer != pass {
			return connect(ctx, all[i], newer, publicKey)
		}
	}
	return link, err
}

var addKey = register // a test stands in for it

func connect(ctx context.Context, place Place, pass, publicKey string) (link Link, err error) {
	err = problem("No server there answered. Choose another place.")
	for n, k := range rand.Perm(len(place.Servers)) {
		if n == 3 {
			break
		}
		if link, err = addKey(ctx, place.Servers[k], pass, publicKey); err == nil {
			link.Place = place.Name
			return link, nil
		}
	}
	return Link{}, err
}
