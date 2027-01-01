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
	path := "/api/v1/ops/app.set_exit"
	if c.device {
		path = "/api/v1/device/exit"
	}
	var out struct {
		NewConfig bool       `json:"new_config"`
		Address   string     `json:"address"`
		Direct    *wire.Exit `json:"direct"`
	}
	if err := c.change(ctx, path, ask, &out); err != nil {
		return false, "", nil, err
	}
	if ip, err := netip.ParseAddr(out.Address); err == nil {
		address = ip.String()
	}
	return out.NewConfig, address, out.Direct, nil
}

// ShareLAN offers the network that this PC is on to the other devices, and this PC as an exit node; "" and false end it. The key is
// this PC's for the way there.
func (c *Client) ShareLAN(ctx context.Context, network, publicKey string, exit bool) (*LAN, error) {
	var out LAN
	if err := c.change(ctx, "/api/v1/device/lan", map[string]any{"net": network, "public_key": publicKey, "exit": exit}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WantDirect says that this device wants to reach its other devices without the server in between, or no longer. local is where it is on
// its own network, for those that are there too; "": not known.
func (c *Client) WantDirect(ctx context.Context, on bool, local string) error {
	return c.change(ctx, "/api/v1/device/direct", map[string]any{"on": on, "local": local}, &struct{}{})
}

// change sends one change, once, and reads the answer.
func (c *Client) change(ctx context.Context, path string, ask any, into any) error {
	body, err := json.Marshal(ask)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, strings.NewReader(string(body)))
	if err != nil {
		return c.safe(err)
	}
	c.sign(req)
	req.Header.Set("Content-Type", "application/json")
	hc := &http.Client{
		Transport:     c.http.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := hc.Do(req)
	if err != nil {
		return c.mapNetError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		if c.device {
			return errOldServer
		}
		return ErrRefused
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var env struct {
		OK     bool            `json:"ok"`
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err != nil || json.Unmarshal(raw, &env) != nil {
		return c.safeText(fmtHTTPStatus(resp.StatusCode))
	}
	if resp.StatusCode != http.StatusOK || !env.OK {
		if env.Error != nil && env.Error.Message != "" {
			return c.safeText(env.Error.Message[:min(len(env.Error.Message), 200)])
		}
		return errors.New(brand.This.Name + " did not confirm the change.")
	}
	if json.Unmarshal(env.Result, into) != nil {
		return c.safeText(fmtHTTPStatus(resp.StatusCode))
	}
	return nil
}
