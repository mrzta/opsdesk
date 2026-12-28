package core

import (
	"context"
	"os"

	"github.com/mrzta/opsdesk/internal/config"
)

// WebOnCommand switches the pages on again when nobody can get at them any more.
const WebOnCommand = "docker exec opsdesk opsdesk-vpn-passwd --web-on"

// TurnOnWebInterface is false when it was on already.
func TurnOnWebInterface(cfg config.Config) bool { return os.Remove(cfg.WebInterfaceOffFile()) == nil }

// RegisterWebInterface registers switching the pages off, for who only uses the apps.
func RegisterWebInterface(r *Registry) {
	define(r, "web_interface.get", ModeRead, "Whether the web interface is on, what switching it off asks for, and how to get it back.", "",
		"part:dict[str, Any]", func(_ context.Context, op OpContext, _ none) (any, error) {
			return map[string]any{"part": map[string]any{
				"on": op.Config.WebInterfaceOn(), "password_sign_in": op.Auth.Enabled, "needs_code": op.Accounts.TOTPEnabled(), "command": WebOnCommand,
			}}, nil
		})
	define(r, "web_interface.set", ModeWrite, "Switch the web interface on, or off after checking the password (and 2FA code).",
		"invalid_input rate_limited invalid_password invalid_code", "on:bool", webInterfaceSet)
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
