package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"

	"wintray/internal/vpn/wire"
)

// VPNReply is what the server answers about this PC's VPN. Only a one-time code brings a token,
// the address inside the VPN and the certificate to expect there.
type VPNReply struct {
	Settings wire.Settings `json:"settings"`
	Token    string        `json:"token"`
	Base     string        `json:"base"`
	Cert     string        `json:"cert_sha256"`
}

// VPNError is a clear no from the server: trying again does not help.
type VPNError struct {
	Text   string
	Status int // HTTP
}

func (e *VPNError) Error() string { return e.Text }

var joinCode = regexp.MustCompile(`^[A-HJ-NP-Z2-9]{16}$`)

// JoinCode cleans a typed one-time code, or returns "" when it is something else.
func JoinCode(s string) string {
	s = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(s))
	if joinCode.MatchString(s) {
		return s
	}
	return ""
}

func (c *Client) vpnAnswer(resp *http.Response, err error) (*VPNReply, error) {
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, wire.MaxMessage+1))
	if err != nil || len(data) > wire.MaxMessage {
		return nil, errors.New("The server's answer about the VPN was cut or too large.")
	}
	var out struct {
		VPNReply
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	jsonErr := json.Unmarshal(data, &out)
	if resp.StatusCode/100 == 2 && jsonErr == nil {
		return &out.VPNReply, nil
	}
	text := out.Error.Message
	if text == "" {
		text = fmtHTTPStatus(resp.StatusCode)
	}
	text = c.redact(text[:min(len(text), 300)])
	if resp.StatusCode/100 == 4 && resp.StatusCode != http.StatusTooManyRequests {
		return nil, &VPNError{Text: text, Status: resp.StatusCode}
	}
	return nil, errors.New(text)
}

func keyBody(key, code string) io.Reader {
	m := map[string]string{"public_key": key}
	if code != "" {
		m["code"] = code
	}
	data, _ := json.Marshal(m)
	return strings.NewReader(string(data))
}

// Reach asks whether the server answers at all and whether its certificate is trusted. Nothing
// secret is sent.
func (c *Client) Reach(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/", nil)
	if err != nil {
		return c.safe(err)
	}
	hc := &http.Client{
		Transport:     c.http.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := hc.Do(req)
	if err != nil {
		return c.mapNetError(err)
	}
	return resp.Body.Close()
}

// VPNSettings asks for this PC's VPN settings.
func (c *Client) VPNSettings(ctx context.Context) (*VPNReply, error) {
	return c.vpnAnswer(c.agentRequest(ctx, http.MethodGet, "/api/agent/vpn/settings", "", nil))
}

// VPNPrepare hands in this PC's new public key. The old key keeps working.
func (c *Client) VPNPrepare(ctx context.Context, key string) (*VPNReply, error) {
	return c.vpnAnswer(c.agentRequest(ctx, http.MethodPost, "/api/agent/vpn/prepare", "application/json", keyBody(key, "")))
}

// VPNConfirm says that the new key works. It only counts when it arrives through that tunnel.
func (c *Client) VPNConfirm(ctx context.Context, key string) error {
	_, err := c.vpnAnswer(c.agentRequest(ctx, http.MethodPost, "/api/agent/vpn/confirm", "application/json", keyBody(key, "")))
	return err
}

// VPNJoin is VPNPrepare for a PC that has only a one-time code. No token is sent.
func (c *Client) VPNJoin(ctx context.Context, key, code string) (*VPNReply, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/pc/join", keyBody(key, code))
	if err != nil {
		return nil, c.safe(err)
	}
	req.Header.Set("Content-Type", "application/json")
	hc := &http.Client{
		Transport:     c.http.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, c.mapNetError(err)
	}
	return c.vpnAnswer(resp, nil)
}

// agentRequest sends one request under /api/agent/ to the configured server, with the same TLS
// rules (and pin) as everything else. A redirect is never followed. The caller closes the body.
func (c *Client) agentRequest(ctx context.Context, method, path, contentType string, body io.Reader) (*http.Response, error) {
	if !strings.HasPrefix(path, "/api/agent/") || strings.Contains(path, "..") {
		return nil, errors.New("Not an agent address.")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, c.safe(err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	hc := &http.Client{
		Transport:     c.http.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := hc.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, c.mapNetError(err)
	}
	return resp, nil
}
