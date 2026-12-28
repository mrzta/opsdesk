package core

import (
	"context"
	"encoding/json"
)

// RegisterServer registers the helper-backed server, network, cert, and DNS
// read operations matching opsdesk/core/server.py and opsdesk/core/dns.py.
func RegisterServer(r *Registry) {
	r.Register(Spec{
		ID:      "server.status",
		Mode:    ModeRead,
		Summary: "Return WireGuard server status from the root helper.",
		Handler: func(ctx context.Context, op OpContext, _ json.RawMessage) (any, error) {
			return ServerStatus(ctx, op), nil
		},
	})
	r.Register(Spec{
		ID:      "server.net_status",
		Mode:    ModeRead,
		Summary: "Return LAN access and client-to-client forwarding status.",
		Handler: func(ctx context.Context, op OpContext, _ json.RawMessage) (any, error) {
			return NetStatus(ctx, op), nil
		},
	})
	r.Register(Spec{
		ID:      "server.cert_status",
		Mode:    ModeRead,
		Summary: "Return TLS certificate status from the root helper.",
		Handler: func(ctx context.Context, op OpContext, _ json.RawMessage) (any, error) {
			return CertStatus(ctx, op), nil
		},
	})
	r.Register(Spec{
		ID:      "server.dns_status",
		Mode:    ModeRead,
		Summary: "Return server DNS resolver status from the root helper.",
		Handler: func(ctx context.Context, op OpContext, _ json.RawMessage) (any, error) {
			return ServerDNSStatus(ctx, op), nil
		},
	})
	r.Register(Spec{
		ID:      "dns.status",
		Mode:    ModeRead,
		Summary: "Return VPN dnsmasq/ad-block status from the root helper.",
		Handler: func(ctx context.Context, op OpContext, _ json.RawMessage) (any, error) {
			return DNSStatus(ctx, op), nil
		},
	})
}

func wgUnit(ctx context.Context, op OpContext) string {
	if op.Helper == nil {
		return "wg-quick@wg0"
	}
	var info map[string]any
	if err := op.Helper.JSON(ctx, &info, "info"); err == nil {
		if iface, ok := info["iface"].(string); ok && iface != "" {
			return "wg-quick@" + iface
		}
	}
	return "wg-quick@wg0"
}

// ServerStatus ports opsdesk/core/server.py:server_status.
func ServerStatus(ctx context.Context, op OpContext) map[string]any {
	if op.Helper == nil {
		return map[string]any{"active": "unknown", "error": "helper not configured", "unit": "wg-quick@wg0"}
	}
	var st map[string]any
	if err := op.Helper.JSON(ctx, &st, "status"); err != nil {
		st = map[string]any{"active": "unknown", "error": err.Error()}
	}
	if _, ok := st["unit"]; !ok {
		st["unit"] = wgUnit(ctx, op)
	}
	return st
}

// NetStatus ports opsdesk/core/server.py:net_status.
func NetStatus(ctx context.Context, op OpContext) map[string]any {
	fallback := func(msg string) map[string]any {
		return map[string]any{
			"error":              msg,
			"lan_access":         false,
			"client_to_client":   false,
			"lan_subnet":         "",
			"default_lan_subnet": "",
			"split_clients":      []string{},
			"c2c_source":         "off",
		}
	}
	if op.Helper == nil {
		return fallback("helper not configured")
	}
	var st map[string]any
	if err := op.Helper.JSON(ctx, &st, "net-status"); err != nil {
		return fallback(err.Error())
	}
	if src, ok := st["c2c_source"].(string); ok && (src == "app" || src == "wg0.conf") {
		st["client_to_client"] = true
	}
	return st
}

// CertStatus ports opsdesk/core/server.py:cert_status.
func CertStatus(ctx context.Context, op OpContext) map[string]any {
	if op.Helper == nil {
		return map[string]any{"present": false, "error": "helper not configured"}
	}
	var res map[string]any
	if err := op.Helper.JSON(ctx, &res, "cert-status"); err != nil {
		return map[string]any{"present": false, "error": err.Error()}
	}
	return res
}

// ServerDNSStatus ports opsdesk/core/server.py:server_dns_status.
func ServerDNSStatus(ctx context.Context, op OpContext) map[string]any {
	if op.Helper == nil {
		return map[string]any{"error": "helper not configured", "via_local": false, "nameservers": []string{}}
	}
	var res map[string]any
	if err := op.Helper.JSON(ctx, &res, "server-dns-status"); err != nil {
		return map[string]any{"error": err.Error(), "via_local": false, "nameservers": []string{}}
	}
	return res
}

// DNSStatus wraps the root helper's `dns-status` read.
func DNSStatus(ctx context.Context, op OpContext) map[string]any {
	if op.Helper == nil {
		return map[string]any{"error": "helper not configured"}
	}
	var res map[string]any
	if err := op.Helper.JSON(ctx, &res, "dns-status"); err != nil {
		return map[string]any{"error": err.Error()}
	}
	return res
}
