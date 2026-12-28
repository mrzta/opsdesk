package core

import (
	"context"
	"encoding/json"
	"path/filepath"
	"regexp"

	"github.com/mrzta/opsdesk/internal/jsonstate"
)

var clientNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$`)

// ValidClientName matches opsdesk/core/clients.py:valid_name.
func ValidClientName(name string) bool {
	if name == "" || name == "server" || !clientNameRe.MatchString(name) {
		return false
	}
	allDigits := true
	for i := 0; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			allDigits = false
			break
		}
	}
	return !allDigits
}

// RegisterClients registers client read operations.
func RegisterClients(r *Registry) {
	r.Register(Spec{
		ID:      "clients.list",
		Mode:    ModeRead,
		Summary: "List WireGuard clients merged with metadata from clients.json.",
		Handler: func(ctx context.Context, op OpContext, _ json.RawMessage) (any, error) {
			return ListClients(ctx, op)
		},
	})
}

// ListClients combines the helper's `status` peer list with metadata in clients.json.
func ListClients(ctx context.Context, op OpContext) (map[string]any, error) {
	if op.Helper == nil {
		return nil, &OpError{Code: "helper_unavailable", Message: "helper not configured", Status: 503}
	}
	var st map[string]any
	if err := op.Helper.JSON(ctx, &st, "status"); err != nil {
		return nil, &OpError{Code: "helper_error", Message: err.Error(), Status: 502}
	}

	meta := map[string]any{}
	if op.Config.State != "" {
		_, _ = jsonstate.ReadJSON(filepath.Join(op.Config.State, "clients.json"), &meta)
	}

	rawClients, _ := st["clients"].([]any)
	out := make([]map[string]any, 0, len(rawClients))
	for _, item := range rawClients {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		row := make(map[string]any, len(m)+1)
		for k, v := range m {
			row[k] = v
		}
		if name, ok := m["name"].(string); ok {
			if cm, ok := meta[name]; ok {
				row["meta"] = cm
			}
		}
		out = append(out, row)
	}
	return map[string]any{"clients": out}, nil
}
