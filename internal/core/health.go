package core

import (
	"context"
	"time"
)

// Health is whether the VPN works, in one word and in a line.
type Health struct {
	State  string `json:"state"`
	Label  string `json:"label"`
	Detail string `json:"detail"`
}

type none struct{}

// HealthStatus asks the root helper, at most once in four seconds for everybody together: anyone may ask this.
func HealthStatus(ctx context.Context, op OpContext) Health {
	return op.Cache.Get("health", 4*time.Second, func() (map[string]any, error) {
		ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second) // it is not only for who asked first
		defer stop()
		return map[string]any{"": healthNow(ctx, op)}, nil
	})[""].(Health)
}

func healthNow(ctx context.Context, op OpContext) Health {
	st, err := op.helperJSON(ctx, "status")
	unit := str(st["unit"])
	switch {
	case err != nil:
		return Health{"unknown", "Status unknown", err.Error()}
	case st["interface"] != "up":
		return Health{"down", "WireGuard down", unit + ": interface down (unit " + str(st["active"]) + ")"}
	case st["ip_forward"] == false:
		return Health{"warn", "No internet for clients", "IPv4 forwarding is off (net.ipv4.ip_forward = 0), so VPN clients connect " +
			"but reach nothing past this server. Fix: run docker compose up -d again " +
			"(the container sets net.ipv4.ip_forward=1), or check the host's sysctl settings."}
	}
	port := ""
	if truthy(st["port"]) {
		port = ", port " + shown(st["port"], "")
	}
	return Health{"ok", "WireGuard up", unit + ": up" + port + ", " + plural(asInt64(st["peer_count"]), "peer")}
}
