// Package core contains the ported Flask-free OpsDesk operations.
package core

import (
	"context"
	"encoding/json"
	"fmt"
)

// HealthResult matches opsdesk.core.health.HealthResult.
type HealthResult struct {
	State  string `json:"state"`
	Label  string `json:"label"`
	Detail string `json:"detail"`
}

// HelperStatus is the subset of `opsdesk-vpn-helper status` used by health.status.
type HelperStatus struct {
	Active    string `json:"active"`
	Unit      string `json:"unit"`
	Interface string `json:"interface"`
	Port      int    `json:"port"`
	PeerCount *int   `json:"peer_count"`
	IPForward *bool  `json:"ip_forward"`
}

// RegisterHealth registers the health.status operation.
func RegisterHealth(r *Registry) {
	r.Register(Spec{
		ID:      "health.status",
		Area:    "health",
		Mode:    ModeRead,
		Summary: "Summarise whether the WireGuard interface is up, for the header health pill.",
		Inputs:  []FieldDesc{},
		Outputs: []OutputDesc{
			{Name: "state", Type: "str"},
			{Name: "label", Type: "str"},
			{Name: "detail", Type: "str"},
		},
		Errors: []string{},
		Handler: func(ctx context.Context, op OpContext, _ json.RawMessage) (any, error) {
			return HealthStatus(ctx, op), nil
		},
	})
}

// HealthStatus ports opsdesk/core/health.py:health_status.
func HealthStatus(ctx context.Context, op OpContext) HealthResult {
	if op.Helper == nil {
		return HealthResult{State: "unknown", Label: "Status unknown", Detail: "helper not configured"}
	}
	var st HelperStatus
	if err := op.Helper.JSON(ctx, &st, "status"); err != nil {
		return HealthResult{State: "unknown", Label: "Status unknown", Detail: err.Error()}
	}

	active := st.Active
	if active == "" {
		active = "unknown"
	}
	unit := st.Unit
	if unit == "" {
		unit = "wg-quick@wg0"
	}

	var state, label, detail string
	switch {
	case st.Interface == "up":
		state, label = "ok", "WireGuard up"
		detail = fmt.Sprintf("%s: up", unit)
		if st.Port != 0 {
			detail += fmt.Sprintf(", port %d", st.Port)
		}
		if st.PeerCount != nil {
			suffix := "s"
			if *st.PeerCount == 1 {
				suffix = ""
			}
			detail += fmt.Sprintf(", %d peer%s", *st.PeerCount, suffix)
		}
	case st.Interface == "down":
		state, label = "down", "WireGuard down"
		detail = fmt.Sprintf("%s: interface down (unit %s)", unit, active)
	case active == "active":
		state, label = "ok", "WireGuard up"
		detail = fmt.Sprintf("%s: %s", unit, active)
	case active == "activating" || active == "reloading" || active == "deactivating":
		state, label = "warn", "WireGuard "+active
		detail = fmt.Sprintf("%s: %s", unit, active)
	default:
		state, label = "down", "WireGuard down"
		detail = fmt.Sprintf("%s: %s", unit, active)
	}

	if state == "ok" && st.IPForward != nil && !*st.IPForward {
		state, label = "warn", "No internet for clients"
		detail = "IPv4 forwarding is off (net.ipv4.ip_forward = 0), so VPN clients connect " +
			"but reach nothing past this server. Fix: run docker compose up -d again " +
			"(the container sets net.ipv4.ip_forward=1), or check the host's sysctl settings."
	}

	return HealthResult{State: state, Label: label, Detail: detail}
}
