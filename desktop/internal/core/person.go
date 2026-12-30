package core

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Signing in with the name and the password that the person who runs the server gave. The password is never sent: app and
// server each prove that they know it, and both proofs cover the certificate that this app sees. So nobody can sit in between,
// although a new server's certificate is trusted by no one. The server's side, and why this holds: internal/people there.

type hello struct {
	ID     string `json:"id"`
	Salt   string `json:"salt"`
	Rounds int    `json:"rounds"`
	Nonce  string `json:"nonce"`
}

func mac(key []byte, text string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(text))
	return h.Sum(nil)
}

// prove gives this app's proof, and the one that the server has to give.
func prove(name, password, nonce string, h hello, bound string) (proof, want []byte, err error) {
	salt, err := base64.StdEncoding.DecodeString(h.Salt)
	if err != nil || len(salt) < 16 || h.Rounds < 100_000 || h.Rounds > 1_000_000 {
		return nil, nil, errOlder
	}
	password = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(password)))
	salted, err := pbkdf2.Key(sha256.New, password, salt, h.Rounds, sha256.Size)
	if err != nil {
		return nil, nil, err
	}
	client := mac(salted, "Client Key")
	stored := sha256.Sum256(client)
	text := strings.Join([]string{"opsdesk-login-1", personName(name), nonce, h.ID, h.Salt, fmt.Sprint(h.Rounds), h.Nonce, bound}, "\n")
	proof = make([]byte, sha256.Size)
	subtle.XORBytes(proof, client, mac(stored[:], text))
	return proof, mac(mac(salted, "Server Key"), text), nil
}

func personName(typed string) string { return strings.ToLower(strings.TrimSpace(typed)) }

var (
	errOlder  = errors.New("This server is older than the app and knows no names and passwords yet. Update it first, on its web page.")
	errPosing = errors.New("The server at this address does not know your password, so nothing was used. Someone may be posing as your server.")
)

// certificate looks at the certificate of a server: its SHA-256, and whether this PC trusts it.
func certificate(ctx context.Context, base string) (sha string, trusted bool, err error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", false, err
	}
	at := u.Host
	if u.Port() == "" {
		at = net.JoinHostPort(u.Hostname(), "443")
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname(),
		InsecureSkipVerify: true}} // nothing is sent here
	conn, err := d.DialContext(ctx, "tcp", at)
	if err != nil {
		return "", false, err
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	between := x509.NewCertPool()
	for _, c := range certs[1:] {
		between.AddCert(c)
	}
	_, err = certs[0].Verify(x509.VerifyOptions{DNSName: u.Hostname(), Intermediates: between})
	sum := sha256.Sum256(certs[0].Raw)
	return hex.EncodeToString(sum[:]), err == nil, nil
}

// machineOf is what the server knows this PC by, another one for each person: it says nothing to anybody else.
func machineOf(name, machine string) string {
	id := sha256.Sum256([]byte("opsdesk-device\n" + personName(name) + "\n" + machine))
	return hex.EncodeToString(id[:16])
}

// newKey makes the WireGuard key of this PC. Only the public half is ever sent.
func newKey() (private, public string, err error) {
	made, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", errors.New("This PC could not make a key.")
	}
	raw := made.Bytes()
	raw[0], raw[31] = raw[0]&248, raw[31]&127|64 // as wg writes it: the same key
	text := base64.StdEncoding.EncodeToString
	return text(raw), text(made.PublicKey().Bytes()), nil
}

// withKey puts this PC's own key into the settings that the server gave. A server from before that made the key itself, and then it is in there.
func withKey(conf, private string) string {
	lines, at := strings.Split(conf, "\n"), -1
	for i, line := range lines {
		name, _, _ := strings.Cut(line, "=")
		if name = strings.TrimSpace(name); strings.EqualFold(name, "PrivateKey") {
			return conf
		} else if at < 0 && strings.EqualFold(name, "[Interface]") {
			at = i + 1
		}
	}
	if at < 0 {
		return conf // no settings: whoever reads them says so
	}
	return strings.Join(slices.Insert(lines, at, "PrivateKey = "+private), "\n")
}

// ErrNoJoin says that the server is from before Join.
var ErrNoJoin = errors.New("the server does not take an invitation from an app yet")

// Join uses the one-time link of an invitation up for this PC, and gives the settings of its device: no name, no password, and the password of the person
// stays. pin is the certificate that the server has to have, or "" for one that this PC trusts. person is "" for the link of a device.
func Join(ctx context.Context, address, pin, token, person, device, machine string) (conf string, where Settings, err error) {
	where = Settings{Address: address, PinSHA256: pin}
	c, err := New(where, "none")
	if err != nil {
		return "", where, err
	}
	defer c.CloseIdleConnections()
	private, public, err := newKey()
	if err != nil {
		return "", where, err
	}
	var got struct{ Config string }
	err = c.post(ctx, "/api/v1/people/join", map[string]string{"token": token, "device": device, "machine": machineOf(person, machine),
		"key": public}, &got)
	if no, ok := errors.AsType[*saidNo](err); errors.Is(err, errOlder) || ok && no.code == "bad_request" {
		err = ErrNoJoin
	}
	return withKey(got.Config, private), where, err
}

// saidNo is a no of the server, in words for the person.
type saidNo struct{ code, text string }

func (n *saidNo) Error() string { return n.text }

// SignIn signs somebody in to the server at address and gives the settings of a device for this PC. machine is always the same
// for this PC. Where is the server, with its certificate when only this sign-in says that it is the right one.
func SignIn(ctx context.Context, address, name, password, device, machine string) (conf string, where Settings, err error) {
	where.Address = address
	sha, trusted, err := certificate(ctx, address)
	if err != nil {
		return "", where, errors.New("The server did not answer. Check your internet connection and try again.")
	}
	bound := "trusted"
	if !trusted {
		bound, where.PinSHA256 = sha, sha // from here on only this one is talked to
	}
	c, err := New(where, "none")
	if err != nil {
		return "", where, err
	}
	defer c.CloseIdleConnections()
	nonce := make([]byte, 24)
	_, _ = rand.Read(nonce)
	var h hello
	ask := map[string]string{"name": personName(name), "nonce": hex.EncodeToString(nonce), "bound": bound}
	if err := c.post(ctx, "/api/v1/people/hello", ask, &h); err != nil {
		return "", where, err
	}
	proof, want, err := prove(name, password, ask["nonce"], h, bound)
	if err != nil {
		return "", where, err
	}
	private, public, err := newKey()
	if err != nil {
		return "", where, err
	}
	var got struct{ Config, Proof string }
	if err := c.post(ctx, "/api/v1/people/login", map[string]string{"name": ask["name"], "id": h.ID, "proof": base64.StdEncoding.EncodeToString(proof),
		"device": device, "machine": machineOf(name, machine), "key": public}, &got); err != nil {
		return "", where, err
	}
	if own, err := base64.StdEncoding.DecodeString(got.Proof); err != nil || !hmac.Equal(own, want) {
		return "", where, errPosing
	}
	return withKey(got.Config, private), where, nil
}

// post sends something and reads the result. What the server says about a no is for the person.
func (c *Client) post(ctx context.Context, path string, in, result any) error {
	data, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(data))
	if err != nil {
		return c.safe(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	hc := &http.Client{Transport: c.http.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req)
	if err != nil {
		return c.mapNetError(err)
	}
	defer resp.Body.Close()
	var out struct {
		OK     bool
		Result json.RawMessage
		Error  struct{ Code, Message string }
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return c.mapNetError(err)
	}
	if json.Unmarshal(body, &out) != nil || !out.OK && (out.Error.Message == "" || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusNotFound) {
		if resp.StatusCode >= 500 {
			return errors.New("The server could not do it now. Try again in a minute.")
		}
		return errOlder
	}
	if !out.OK {
		return &saidNo{out.Error.Code, out.Error.Message}
	}
	return json.Unmarshal(out.Result, result)
}
