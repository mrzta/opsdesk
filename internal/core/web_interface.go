package core

import (
	"context"
	"fmt"
	"os"

	"github.com/mrzta/opsdesk/internal/config"
)

// WebOnCommand opens the pages again, from everywhere, when nobody can get at them any more.
const WebOnCommand = "docker exec opsdesk opsdesk-vpn-passwd --web-on"

// TurnOnWebInterface is false when it was on already.
func TurnOnWebInterface(cfg config.Config) bool { return os.Remove(cfg.WebInterfaceOffFile()) == nil }

// OpenFromEverywhere is false when only the inside of the VPN never was asked for.
func OpenFromEverywhere(cfg config.Config) bool { return os.Remove(cfg.InsideOnlyFile()) == nil }

// RegisterWebInterface registers switching the pages off, for who only uses the apps.
func RegisterWebInterface(r *Registry) {
	define(r, "web_interface.get", ModeRead, "Whether the web interface is on, what switching it off asks for, and how to get it back.", "",
		"part:dict[str, Any]", func(ctx context.Context, op OpContext, _ none) (any, error) {
			return map[string]any{"part": map[string]any{
				"on": op.Config.WebInterfaceOn(), "password_sign_in": op.Auth.Enabled, "needs_code": op.Accounts.TOTPEnabled(), "command": WebOnCommand,
				"inside_only": op.Config.InsideOnly(), "vpn_address": op.vpnBase(ctx),
				"domain": op.Domain.State(),
			}}, nil
		})
	define(r, "web_interface.set", ModeWrite, "Switch the web interface on, or off after checking the password (and 2FA code).",
		"invalid_input rate_limited invalid_password invalid_code", "on:bool", webInterfaceSet)
	define(r, "web_interface.certificate", ModeWrite, "Ask again, now, for the certificate that browsers trust.", "not_found port_taken rate_limited", "",
		func(_ context.Context, op OpContext, _ none) (any, error) {
			if op.Config.Domain == "" {
				return nil, fail("not_found", "This server has no name yet.", 404)
			}
			minutes, problem := op.Domain.Again()
			if problem != "" {
				return nil, fail("port_taken", problem, 409)
			}
			if minutes > 0 {
				return nil, fail("rate_limited", fmt.Sprintf("Let's Encrypt refuses everything when it is asked too often. Try again in %d minutes.", minutes), 429)
			}
			return map[string]any{}, nil
		})
	define(r, "web_interface.inside_only", ModeWrite, "Open the admin's pages only from inside the VPN, or from everywhere. Switched on from inside only.",
		"not_inside confirm_needed", "on:bool", insideOnlySet)
}

type insideOnlyInput struct {
	On bool `json:"on"`
}

func insideOnlySet(ctx context.Context, op OpContext, in insideOnlyInput) (any, error) {
	if !in.On {
		if err := op.needConfirmed(); err != nil {
			return nil, err
		}
		if OpenFromEverywhere(op.Config) {
			op.Log("web_inside_only_off", "")
		}
		return map[string]any{"on": false}, nil
	}
	// Who asks from inside has just shown that it works, and is not locked out.
	if op.Inside == nil || !op.Inside() {
		return nil, fail("not_inside", "First open this page through the VPN: switch the VPN on here, go to "+op.vpnBase(ctx)+" and sign in. Then switch this on there.", 409)
	}
	if !op.Config.InsideOnly() {
		if err := os.WriteFile(op.Config.InsideOnlyFile(), nil, 0o600); err != nil {
			return nil, err
		}
		op.Log("web_inside_only_on", "")
	}
	return map[string]any{"on": true}, nil
}

type webInterfaceInput struct {
	On       bool   `json:"on"`
	Password string `json:"password" def:"" secret:"1"`
	Code     string `json:"code" def:"" secret:"1"`
}

func webInterfaceSet(_ context.Context, op OpContext, in webInterfaceInput) (any, error) {
	if in.On {
		if TurnOnWebInterface(op.Config) {
			op.Log("web_interface_on", "")
		}
		return map[string]any{"on": true}, nil
	}
	if !op.Auth.Enabled {
		return nil, inputError("Password sign-in is off on this server, so the web interface stays on.")
	}
	if err := op.checkBoth(in.Password, in.Code); err != nil {
		return nil, err
	}
	if op.Config.WebInterfaceOn() {
		if err := os.WriteFile(op.Config.WebInterfaceOffFile(), nil, 0o600); err != nil {
			return nil, err
		}
		op.Log("web_interface_off", "")
	}
	return map[string]any{"on": false}, nil
}
