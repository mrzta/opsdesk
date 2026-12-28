package core

import (
	"context"
	"encoding/json"
	"errors"
	"os"

	"github.com/mrzta/opsdesk/internal/config"
)

const WebInterfaceTurnOnCommand = "docker exec opsdesk opsdesk-vpn-passwd --web-on"

// TurnOnWebInterface removes the web-interface-off marker file, returning true if it existed.
func TurnOnWebInterface(cfg config.Config) bool {
	if cfg.State == "" {
		return false
	}
	err := os.Remove(cfg.WebInterfaceOffFile())
	return err == nil || (!errors.Is(err, os.ErrNotExist) && false)
}

// RegisterWebInterface registers web_interface.get and web_interface.set.
func RegisterWebInterface(r *Registry) {
	r.Register(Spec{
		ID:      "web_interface.get",
		Area:    "web_interface",
		Mode:    ModeRead,
		Summary: "Whether the web interface is on, what switching it off asks for, and how to get it back.",
		Inputs:  []FieldDesc{},
		Outputs: []OutputDesc{{Name: "part", Type: "dict[str, Any]"}},
		Errors:  []string{},
		Handler: handleWebInterfaceGet,
	})
	r.Register(Spec{
		ID:      "web_interface.set",
		Area:    "web_interface",
		Mode:    ModeWrite,
		Summary: "Switch the web interface on, or off after checking the password (and 2FA code).",
		Inputs: []FieldDesc{
			{Name: "on", Type: "bool", Required: true},
			{Name: "password", Type: "str", Required: false, Default: "", Secret: true},
			{Name: "code", Type: "str", Required: false, Default: "", Secret: true},
		},
		Outputs: []OutputDesc{{Name: "on", Type: "bool"}},
		Errors:  []string{"invalid_input", "rate_limited", "invalid_password", "invalid_code"},
		Handler: handleWebInterfaceSet,
	})
}

func handleWebInterfaceGet(_ context.Context, op OpContext, raw json.RawMessage) (any, error) {
	if _, err := parseEmptyInput(raw); err != nil {
		return nil, err
	}
	needsCode := false
	if op.Accounts != nil {
		needsCode = op.Accounts.TOTPEnabled()
	}
	return map[string]any{
		"part": map[string]any{
			"on":               op.Config.WebInterfaceOn(),
			"password_sign_in": op.Auth == nil || op.Auth.Enabled,
			"needs_code":       needsCode,
			"command":          WebInterfaceTurnOnCommand,
		},
	}, nil
}

func handleWebInterfaceSet(_ context.Context, op OpContext, raw json.RawMessage) (any, error) {
	var inp struct {
		On       *bool  `json:"on"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeStrictObject(raw, map[string]string{
		"on":       "bool",
		"password": "str",
		"code":     "str",
	}, &inp); err != nil {
		return nil, err
	}
	if inp.On == nil {
		return nil, &OpError{Code: "invalid_input", Message: "missing input: on", Status: 400}
	}
	if *inp.On {
		if TurnOnWebInterface(op.Config) {
			op.logAction("web_interface_on", "")
		}
		return map[string]any{"on": true}, nil
	}
	if op.Auth != nil && !op.Auth.Enabled {
		return nil, &OpError{
			Code:    "invalid_input",
			Message: "Password sign-in is off on this server, so the web interface stays on.",
			Status:  400,
		}
	}
	if err := checkPassword(op, inp.Password); err != nil {
		return nil, err
	}
	if err := checkSecondFactorIfOn(op, inp.Code); err != nil {
		return nil, err
	}
	if op.Config.WebInterfaceOn() {
		f, err := os.OpenFile(op.Config.WebInterfaceOffFile(), os.O_WRONLY|os.O_CREATE, 0o600)
		if err == nil {
			_ = f.Close()
		}
		op.logAction("web_interface_off", "")
	}
	return map[string]any{"on": false}, nil
}
