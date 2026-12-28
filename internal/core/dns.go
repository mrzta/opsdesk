package core

import (
	"context"
	"encoding/json"
)

// RegisterDNS registers additional DNS read operations matching opsdesk/core/dns.py.
func RegisterDNS(r *Registry) {
	r.Register(Spec{
		ID:      "dns.server_status",
		Mode:    ModeRead,
		Summary: "Return dnsmasq blocklist/resolver server status.",
		Handler: func(ctx context.Context, op OpContext, _ json.RawMessage) (any, error) {
			return DNSServerStatus(ctx, op), nil
		},
	})
	r.Register(Spec{
		ID:      "dns.zone_status",
		Mode:    ModeRead,
		Summary: "Return internal DNS zone status and records.",
		Handler: func(ctx context.Context, op OpContext, _ json.RawMessage) (any, error) {
			return ZoneStatus(ctx, op), nil
		},
	})
	r.Register(Spec{
		ID:      "dns.bypass_status",
		Mode:    ModeRead,
		Summary: "Return DNS bypass detection status from the root helper.",
		Handler: func(ctx context.Context, op OpContext, _ json.RawMessage) (any, error) {
			return DNSBypassStatus(ctx, op), nil
		},
	})
}

// DNSServerStatus ports opsdesk/core/dns.py:dns_server_status.
func DNSServerStatus(ctx context.Context, op OpContext) map[string]any {
	fallback := func(msg string) map[string]any {
		return map[string]any{
			"error":     msg,
			"running":   false,
			"ready":     false,
			"lists":     []any{},
			"allow":     []any{},
			"upstreams": []any{},
		}
	}
	if op.Helper == nil {
		return fallback("helper not configured")
	}
	var res map[string]any
	if err := op.Helper.JSON(ctx, &res, "dns-server-status"); err != nil {
		return fallback(err.Error())
	}
	return res
}

// ZoneStatus ports opsdesk/core/dns.py:zone_status.
func ZoneStatus(ctx context.Context, op OpContext) map[string]any {
	fallback := func(msg string) map[string]any {
		return map[string]any{
			"error":          msg,
			"enabled":        false,
			"ready":          false,
			"records":        []any{},
			"manual_records": []any{},
			"desired_auto":   []any{},
			"drift":          map[string]any{"add": []any{}, "remove": []any{}},
			"zone":           "",
			"server":         map[string]any{"error": msg, "running": false, "ready": false},
		}
	}
	if op.Helper == nil {
		return fallback("helper not configured")
	}
	var res map[string]any
	if err := op.Helper.JSON(ctx, &res, "zone-status"); err != nil {
		return fallback(err.Error())
	}
	return res
}

// DNSBypassStatus wraps the root helper's `dns-bypass-status` read.
func DNSBypassStatus(ctx context.Context, op OpContext) map[string]any {
	if op.Helper == nil {
		return map[string]any{"error": "helper not configured"}
	}
	var res map[string]any
	if err := op.Helper.JSON(ctx, &res, "dns-bypass-status"); err != nil {
		return map[string]any{"error": err.Error()}
	}
	return res
}
