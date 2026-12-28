package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"wintray/brand"
	"wintray/internal/vpn/wire"
)

// ExitWhy is why the exit node can not be chosen here, "" when it can.
func ExitWhy(s *Status, live bool) string {
	switch {
	case s == nil || !live:
		return "Not connected"
	case slices.Contains(s.Missing, "exits"):
		return "Exit nodes could not be read"
	case s.Me.CanSetExit:
		return ""
	case s.Me.Scope == "exit" || s.Me.Scope == "manage":
		return "Only from this token's own PC, over the VPN"
	}
	return "This token can only look. Make one that may choose the exit node"
}

// SetExit asks the server to change the exit node of this token's device ("" = none). It is
// sent once, never retried and never follows a redirect. newConfig means this PC must load
// its VPN config again before the choice does anything. address is the exit's public address when
// the server knows it.
func (c *Client) SetExit(ctx context.Context, exit string) (newConfig bool, address string, err error) {
	newConfig, address, _, err = c.setExit(ctx, map[string]string{"exit": exit})
	return
}

// OldServer reports whether the server is from before a PC could speak for itself.
func OldServer(err error) bool { return errors.Is(err, errOldServer) }

// DirectExit asks for this PC's own connection to the exit node, for the key it just made. nil: this one is
// only reached through the server, which now sends this PC's internet there.
func (c *Client) DirectExit(ctx context.Context, exit, publicKey string) (*wire.Exit, string, error) {
	_, address, direct, err := c.setExit(ctx, map[string]string{"exit": exit, "public_key": publicKey})
	if err == nil && direct != nil {
		if direct.Name != exit {
			return nil, "", errors.New("The server answered with another exit node.")
		}
		err = direct.Validate()
	}
	return direct, address, err
}

func (c *Client) setExit(ctx context.Context, ask map[string]string) (newConfig bool, address string, direct *wire.Exit, err error) {
	body, err := json.Marshal(ask)
	if err != nil {
		return false, "", nil, err
	}
	path := "/api/v1/ops/app.set_exit"
	if c.device {
		path = "/api/v1/device/exit"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, strings.NewReader(string(body)))
	if err != nil {
		return false, "", nil, c.safe(err)
	}
	c.sign(req)
	req.Header.Set("Content-Type", "application/json")
	hc := &http.Client{
		Transport:     c.http.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := hc.Do(req)
	if err != nil {
		return false, "", nil, c.mapNetError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		if c.device {
			return false, "", nil, errOldServer
		}
		return false, "", nil, ErrRefused
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var env struct {
		OK     bool `json:"ok"`
		Result struct {
			NewConfig bool       `json:"new_config"`
			Address   string     `json:"address"`
			Direct    *wire.Exit `json:"direct"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err != nil || json.Unmarshal(raw, &env) != nil {
		return false, "", nil, c.safeText(fmtHTTPStatus(resp.StatusCode))
	}
	if resp.StatusCode != http.StatusOK || !env.OK {
		if env.Error != nil && env.Error.Message != "" {
			return false, "", nil, c.safeText(env.Error.Message[:min(len(env.Error.Message), 200)])
		}
		return false, "", nil, errors.New(brand.This.Name + " did not confirm the change.")
	}
	if ip, err := netip.ParseAddr(env.Result.Address); err == nil {
		address = ip.String()
	}
	return env.Result.NewConfig, address, env.Result.Direct, nil
}
