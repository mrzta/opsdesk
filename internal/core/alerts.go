package core

import (
	"context"
	"encoding/json"
	"path/filepath"

	"github.com/mrzta/opsdesk/internal/jsonstate"
)

var secretAlertKeys = map[string]bool{
	"secret":   true,
	"token":    true,
	"password": true,
}

// RegisterAlerts registers alert read operations matching opsdesk/core/alerts.py.
func RegisterAlerts(r *Registry) {
	r.Register(Spec{
		ID:      "alerts.get",
		Mode:    ModeRead,
		Summary: "Read alert settings (secrets withheld), client names, and last delivery.",
		Handler: func(ctx context.Context, op OpContext, _ json.RawMessage) (any, error) {
			return AlertsGet(ctx, op), nil
		},
	})
}

// AlertsGet reads alerts.json (redacting secret values) and alerts-state.json.
func AlertsGet(ctx context.Context, op OpContext) map[string]any {
	settings := map[string]any{}
	state := map[string]any{}
	if op.Config.State != "" {
		_, _ = jsonstate.ReadJSON(filepath.Join(op.Config.State, "alerts.json"), &settings)
		_, _ = jsonstate.ReadJSON(filepath.Join(op.Config.State, "alerts-state.json"), &state)
	}

	names := []string{}
	if op.Helper != nil {
		var st map[string]any
		if err := op.Helper.JSON(ctx, &st, "status"); err == nil {
			if raw, ok := st["clients"].([]any); ok {
				for _, item := range raw {
					if m, ok := item.(map[string]any); ok {
						if n, ok := m["name"].(string); ok && n != "" {
							names = append(names, n)
						}
					}
				}
			}
		}
	}

	return map[string]any{
		"settings":      redactSecrets(settings),
		"clients":       names,
		"last_delivery": state["last_delivery"],
	}
}

func redactSecrets(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if nested, ok := v.(map[string]any); ok {
			out[k] = redactSecrets(nested)
			continue
		}
		if secretAlertKeys[k] {
			if s, ok := v.(string); ok && s != "" {
				out[k+"_set"] = true
				out[k] = ""
				continue
			}
			out[k+"_set"] = false
			out[k] = ""
			continue
		}
		out[k] = v
	}
	return out
}
