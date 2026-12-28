package core

import (
	"context"
	"encoding/json"
	"path/filepath"
	"regexp"

	"github.com/mrzta/opsdesk/internal/clientmeta"
	"github.com/mrzta/opsdesk/internal/connectfrom"
	"github.com/mrzta/opsdesk/internal/dnsbypass"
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
		Area:    "clients",
		Mode:    ModeRead,
		Summary: "List all VPN clients with live status, metadata, traffic, and interface uptime.",
		Inputs: []FieldDesc{
			{Name: "with_spark", Type: "bool", Required: false, Default: true},
			{Name: "now", Type: "float | None", Required: false, Default: nil},
		},
		Outputs: []OutputDesc{
			{Name: "clients", Type: "list[dict[str, Any]]"},
		},
		Errors: []string{"helper_failed"},
		Handler: func(ctx context.Context, op OpContext, _ json.RawMessage) (any, error) {
			return ListClients(ctx, op)
		},
	})
}

// ListClients combines the helper's `status` peer list with clients.json metadata,
// friendly endpoint labels, device type guesses, and DNS bypass classification.
func ListClients(ctx context.Context, op OpContext) (map[string]any, error) {
	if op.Helper == nil {
		return nil, &OpError{Code: "helper_unavailable", Message: "helper not configured", Status: 503}
	}
	var st map[string]any
	if op.Snapshot != nil {
		var err error
		st, err = op.Snapshot(ctx)
		if err != nil {
			return nil, &OpError{Code: "helper_failed", Message: err.Error(), Status: 502}
		}
	} else {
		if err := op.Helper.JSON(ctx, &st, "snapshot"); err != nil {
			return nil, &OpError{Code: "helper_failed", Message: err.Error(), Status: 502}
		}
	}

	var bypass map[string]any
	_ = op.Helper.JSON(ctx, &bypass, "dns-bypass-status")
	dnsMap := dnsbypass.ByName(bypass)

	rawMeta := map[string]any{}
	places := map[string]string{}
	if op.Config.State != "" {
		_, _ = jsonstate.ReadJSON(filepath.Join(op.Config.State, "clients.json"), &rawMeta)
	}
	// Support both v1 format {"version": 1, "clients": {...}, "places": {...}} and legacy flat format.
	meta := rawMeta
	if v, ok := rawMeta["clients"].(map[string]any); ok {
		meta = v
		if pm, ok := rawMeta["places"].(map[string]any); ok {
			for k, pv := range pm {
				if s, ok := pv.(string); ok {
					places[k] = s
				}
			}
		}
	}

	rawClients, _ := st["clients"].([]any)
	hosts := make([]string, 0, len(rawClients))
	for _, item := range rawClients {
		if m, ok := item.(map[string]any); ok {
			if ep, ok := m["endpoint"].(string); ok {
				hosts = append(hosts, connectfrom.EndpointHost(ep))
			}
		}
	}
	epLabels := connectfrom.LabelsForHosts(hosts)

	out := make([]map[string]any, 0, len(rawClients))
	for _, item := range rawClients {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		row := make(map[string]any, len(m)+6)
		for k, v := range m {
			row[k] = v
		}
		name, _ := m["name"].(string)
		cmMap, _ := meta[name].(map[string]any)
		if cm, ok := meta[name]; ok {
			row["meta"] = cm
		}
		if row["device_type"] == nil && name != "" {
			if cmMap != nil {
				if dt, ok := cmMap["type"].(string); ok && dt != "" {
					row["device_type"] = dt
				}
			}
			if row["device_type"] == nil {
				row["device_type"] = clientmeta.GuessType(name)
			}
		}
		if ep, ok := m["endpoint"].(string); ok && ep != "" {
			h := connectfrom.EndpointHost(ep)
			if p := places[h]; p != "" {
				row["endpoint_label"] = p
			} else if label := epLabels[h]; label != "" {
				row["endpoint_label"] = label
			}
		}
		cls := dnsbypass.ClassifyDNS(dnsMap[name], cmMap)
		row["dns_state"] = cls.DNSState
		row["dns_label"] = cls.DNSLabel
		row["dns_config"] = cls.DNSConfig
		out = append(out, row)
	}
	return map[string]any{"clients": out}, nil
}
