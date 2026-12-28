package core

import (
	"context"
	"strings"

	"github.com/mrzta/opsdesk/internal/formatting"
)

// The network record: the VPN server, DNS and LAN access, each with its one state. A part that cannot be read
// says so and leaves the others alone.

// RegisterNetwork registers it.
func RegisterNetwork(r *Registry) {
	define(r, "network.summary", ModeRead, "The network record: VPN server, DNS and LAN access, each with its one state.", "",
		"network:dict[str, Any], time:int", func(ctx context.Context, op OpContext, _ none) (any, error) {
			return map[string]any{"network": map[string]any{
				"id": "network", "vpn": op.vpnPart(ctx), "dns": op.dnsPart(ctx), "lan": op.lanPart(ctx),
			}, "time": op.now()}, nil
		})
}

func partState(key, label, tone string, since int64, detail string) map[string]any {
	return map[string]any{"key": key, "label": label, "tone": tone, "since": since, "detail": detail}
}

// ask is what the helper says, or its error under "error".
func (o OpContext) ask(ctx context.Context, command string) map[string]any {
	st, err := o.helperJSON(ctx, command)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	return st
}

func vpnState(st map[string]any) map[string]any {
	if problem := str(st["error"]); problem != "" {
		return partState("unknown", "Can't tell", "warn", 0, problem)
	}
	if st["interface"] != "up" {
		return partState("down", "Down", "bad", 0, "The WireGuard interface is not present: no device can connect.")
	}
	var problems []string
	if port, want := asInt64(st["port"]), asInt64(st["configured_port"]); port != 0 && want != 0 && port != want {
		problems = append(problems, "listening on port "+shown(st["port"], "")+", expected "+shown(st["configured_port"], ""))
	}
	if loaded, want := st["peer_count"], st["expected_peers"]; loaded != nil && want != nil && asInt64(loaded) < asInt64(want) {
		problems = append(problems, "only "+shown(loaded, "0")+" of "+shown(want, "0")+" enabled devices are loaded")
	}
	if len(problems) > 0 {
		return partState("partial", "Needs a look", "warn", asInt64(st["since"]), strings.Join(problems, "; "))
	}
	return partState("up", "Running", "ok", asInt64(st["since"]), "")
}

func (o OpContext) vpnPart(ctx context.Context) map[string]any {
	st := o.ask(ctx, "status")
	info, _ := o.helperJSON(ctx, "info")
	if _, told := st["unit"]; !told {
		st["unit"] = "wg-quick@" + shown(info["iface"], "wg0")
	}
	if o.Status != nil {
		o.Status.Remember(st)
	}
	var snap map[string]any
	if o.Snapshot != nil {
		snap, _ = o.Snapshot(ctx)
	}
	seen := map[string]int64{}
	for _, p := range rows(snap["peers"]) {
		seen[str(p["pubkey"])] = asInt64(p["handshake"])
	}
	online, total := 0, 0
	for _, c := range rows(snap["clients"]) {
		if truthy(has(c, "enabled", true)) {
			total++
			if at := seen[str(c["pubkey"])]; at != 0 && o.now()-at < onlineSecs {
				online++
			}
		}
	}
	upSince := int64(0)
	if st["interface"] == "up" {
		upSince = asInt64(st["since"])
	}
	var port any
	if port = st["port"]; !truthy(port) {
		if port = st["configured_port"]; !truthy(port) {
			port = nil
		}
	}
	return map[string]any{
		"state": vpnState(st), "unit": str(st["unit"]), "interface": str(info["iface"]), "port": port,
		"peers_online": online, "peers_total": total, "up_since": upSince,
		"defaults": map[string]any{
			"split":     map[string]any{"endpoint": str(info["split_endpoint"]), "allowed": str(info["split_allowed"])},
			"full":      map[string]any{"endpoint": str(info["full_endpoint"]), "allowed": str(info["full_allowed"])},
			"keepalive": shown(info["split_keepalive"], ""),
			"dns":       bothDNS(o.ask(ctx, "dns-status")),
		},
	}
}

func bothDNS(st map[string]any) []string {
	out := []string{}
	for _, key := range []string{"dns1", "dns2"} {
		if at := str(st[key]); at != "" {
			out = append(out, at)
		}
	}
	return out
}

func dnsState(srv map[string]any, needsUpdate int64) map[string]any {
	switch {
	case truthy(srv["error"]) && !truthy(srv["installed"]):
		return partState("unknown", "Can't tell", "warn", 0, str(srv["error"]))
	case !truthy(srv["installed"]) || !truthy(srv["configured"]):
		return partState("off", "Not set up", "idle", 0, "DNS for VPN clients is not set up on this server.")
	case !truthy(srv["running"]):
		return partState("stopped", "Stopped", "bad", 0, shown(srv["detail"], "The DNS service is not running."))
	case !truthy(srv["ready"]):
		return partState("not_answering", "Not answering", "bad", 0, str(srv["detail"]))
	case asInt64(srv["paused_until"]) != 0:
		return partState("paused", "Blocking paused", "warn", asInt64(srv["paused_until"]), "Ad blocking is paused and turns itself back on.")
	case needsUpdate != 0:
		verb := "use"
		if needsUpdate == 1 {
			verb = "uses"
		}
		return partState("stale", "Devices use other DNS", "warn", 0, formatting.Plural(int(needsUpdate), "device")+" still "+verb+" other DNS.")
	case truthy(srv["blocking"]):
		return partState("answering", "Answering", "ok", 0, "Ad blocking is on.")
	}
	return partState("answering", "Answering", "ok", 0, "Ad blocking is off.")
}

func dict(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func (o OpContext) dnsPart(ctx context.Context) map[string]any {
	zs := o.ask(ctx, "zone-status")
	srv, told := zs["server"].(map[string]any)
	if truthy(zs["error"]) {
		srv = map[string]any{"error": zs["error"]}
	} else if !told {
		srv = o.ask(ctx, "dns-server-status")
	}
	cl, own := o.ask(ctx, "dns-status"), o.ask(ctx, "server-dns-status")
	today, counts, drift := dict(dict(srv["stats"])["today"]), dict(srv["list_counts"]), dict(zs["drift"])
	needsUpdate, vpnIP := asInt64(cl["needs_update_count"]), shown(srv["vpn_ip"], str(zs["vpn_ip"]))
	records, presets, full, split := []any{}, []any{}, []any{}, []any{}
	for _, r := range rows(zs["records"]) {
		records = append(records, map[string]any{"domain": str(r["domain"]), "answer": str(r["answer"]), "kind": str(r["kind"]), "source": str(r["source"])})
	}
	for _, p := range rows(srv["presets"]) {
		presets = append(presets, map[string]any{"id": str(p["id"]), "label": str(p["label"]), "url": str(p["url"]), "domains": asInt64(counts[str(p["url"])])})
	}
	for _, c := range rows(cl["clients"]) {
		full = append(full, map[string]any{"name": str(c["name"]), "dns": texts(c["dns"]), "needs_update": truthy(c["needs_update"])})
	}
	for _, c := range rows(cl["split_clients"]) {
		split = append(split, map[string]any{"name": str(c["name"]), "dns": texts(c["dns"])})
	}
	percent, _ := today["pct"].(float64)
	return map[string]any{
		"state": dnsState(srv, needsUpdate),
		"service": map[string]any{
			"installed": truthy(srv["installed"]), "running": truthy(srv["running"]), "answering": truthy(srv["ready"]),
			"vpn_ip": vpnIP, "detail": shown(srv["detail"], str(srv["error"])),
		},
		"blocking": map[string]any{
			"enabled": truthy(srv["blocking"]), "nightly": truthy(srv["nightly"]), "paused_until": asInt64(srv["paused_until"]),
			"lists": texts(srv["lists"]), "presets": presets, "allow": texts(srv["allow"]),
			"domains_blocked": asInt64(srv["blocked_count"]), "lists_updated": asInt64(srv["lists_updated"]), "lists_error": str(srv["lists_error"]),
			"queries_today": asInt64(today["queries"]), "blocked_today": asInt64(today["blocked"]), "blocked_pct_today": pyFloat(percent),
		},
		"upstreams": texts(srv["upstreams"]),
		"internal": map[string]any{
			"enabled": truthy(zs["enabled"]), "ready": truthy(zs["ready"]), "zone": str(zs["zone"]), "zones": texts(zs["zones"]),
			"records": records, "drift_add": count(drift["add"]), "drift_remove": count(drift["remove"]),
		},
		"clients": map[string]any{
			"dns": bothDNS(cl), "uses_internal": vpnIP != "" && str(cl["dns1"]) == vpnIP, "needs_update": needsUpdate, "full": full, "split": split,
		},
		"resolver": map[string]any{
			"via_local": truthy(own["via_local"]), "nameservers": texts(own["nameservers"]), "detail": shown(own["detail"], str(own["error"])),
		},
	}
}

func count(v any) int {
	list, _ := v.([]any)
	return len(list)
}

func lanState(st map[string]any) map[string]any {
	switch {
	case truthy(st["error"]):
		return partState("unknown", "Can't tell", "warn", 0, str(st["error"]))
	case truthy(st["lan_access"]):
		return partState("on", "On", "ok", 0, "VPN devices can reach "+shown(st["lan_subnet"], "the LAN")+".")
	case !hasLAN(st):
		return partState("none", "None here", "idle", 0, "This server has no private network of its own, only the VPN.")
	}
	return partState("off", "Off", "idle", 0, "VPN devices cannot reach the server's LAN.")
}

func (o OpContext) lanPart(ctx context.Context) map[string]any {
	st := o.netStatus(ctx)
	var snap map[string]any
	if o.Snapshot != nil {
		snap, _ = o.Snapshot(ctx)
	}
	byKey, endpoints := map[string]string{}, map[string]string{}
	for _, p := range rows(snap["peers"]) {
		byKey[str(p["pubkey"])] = str(p["endpoint"])
	}
	for _, c := range rows(snap["clients"]) {
		endpoints[str(c["name"])] = byKey[str(c["pubkey"])]
	}
	split := []any{}
	for _, c := range rows(st["split_clients"]) {
		name := str(c["name"])
		split = append(split, map[string]any{"name": name, "has_lan": truthy(c["has_lan"]), "here": onLAN(st, endpoints[name]), "allowed": str(c["allowed"])})
	}
	return map[string]any{
		"state": lanState(st), "available": hasLAN(st), "lan_access": truthy(st["lan_access"]),
		"subnet": str(st["lan_subnet"]), "default_subnet": str(st["default_lan_subnet"]),
		"detected":   map[string]any{"device": str(st["lan_dev"]), "ip": str(st["lan_ip"])},
		"vpn_subnet": str(st["wg_subnet"]), "client_to_client": truthy(st["client_to_client"]),
		"c2c_source": shown(st["c2c_source"], "off"), "c2c_adoptable": st["c2c_source"] == "wg0.conf", "split_clients": split,
	}
}
