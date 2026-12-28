package core

import (
	"context"
	"log"
	"net/netip"
	"strings"
	"time"
)

// The VPN server itself, its certificate, and what devices may reach.

// RegisterServer registers them.
func RegisterServer(r *Registry) {
	define(r, "server.restart", ModeWrite, "Restart the WireGuard service and verify the interface and peers come back.",
		"not_confirmed helper_failed", "unit:str, port:int | str, peer_count:int | None, expected_peers:int | None"+rawOut, serverRestart)
	define(r, "server.dns_apply", ModeWrite, "Point this server's /etc/resolv.conf at its own local DNS resolver (127.0.0.1).",
		"helper_failed", "backup:str"+rawOut, serverDNSApply)
	define(r, "server.cert_renew", ModeWrite, "Run certificate renewal via the root helper.",
		"helper_failed", "changed:bool"+rawOut, certRenew)
	define(r, "server.cert_settings_save", ModeWrite, "Save certificate renewal email and Cloudflare API token settings.",
		"helper_failed", "token_configured:bool, token_tested:bool, token_ok:bool, token_detail:str"+rawOut, certSettingsSave)
	define(r, "server.cert_token_test", ModeRead, "Verify the stored Cloudflare API token with Cloudflare.",
		"helper_failed", "ok:bool, detail:str", certTokenTest)
	define(r, "network.apply", ModeWrite, "Apply LAN access, client-to-client, LAN subnet, and split-client settings.",
		"invalid_client helper_failed", "lan_access:bool, lan_subnet:str, client_to_client:bool, after:str, clients_changed:tuple[str, ...]"+rawOut, networkApply)
	define(r, "network.test_host", ModeRead, "Test TCP reachability to a LAN host and port from the VPN server.",
		"test_failed", "host:str, port:str, reachable:bool, detail:str"+rawOut, networkTestHost)
	define(r, "network.adopt_c2c", ModeWrite, "Adopt a hand-made wg0.conf client-to-client rule into app management.",
		"not_confirmed helper_failed", "backup:str"+rawOut, adoptC2C)
	define(r, "server.settings", ModeRead, "The WireGuard server's settings, or a proposal when this machine has no VPN yet.",
		"helper_failed", "configured:bool, settings:dict[str, str], interfaces:list[dict[str, str]], published_port:str, moving_to:str", serverSettings)
	define(r, "server.setup", ModeWrite, "Create this machine's VPN: keys, network, firewall rules and DNS, then start WireGuard.",
		"setup_failed", "address:str, port:int, behind_router:bool, notes:list[str]", serverSetup)
	define(r, "server.settings_save", ModeWrite, "Change the server's public address, port, MTU, keepalive and full-tunnel traffic, live.",
		"invalid_settings", "profiles_changed:list[str], port_note:str, warnings:list[str]", serverSettingsSave)
}

type ackInput struct {
	Ack bool `json:"ack" def:"false"`
}

func serverRestart(ctx context.Context, op OpContext, in ackInput) (any, error) {
	if !in.Ack {
		return nil, fail("not_confirmed", "Restart not confirmed.", 400)
	}
	res, err := op.order(ctx, order{action: "restart", sorry: "Restart failed: "}, "restart")
	if err != nil {
		return nil, err
	}
	if op.Status != nil {
		op.Status.DropStatus()
	}
	op.dropState()
	unit, port := str(res["unit"]), res["port"]
	if unit == "" {
		unit = op.wgUnit(ctx)
	}
	if !truthy(port) {
		port = ""
	}
	peers := "-"
	if n, ok := res["peer_count"].(float64); ok {
		peers = shown(n, "0")
	}
	op.logAction("restart", "ok", field{Key: "peers", Value: peers}, field{Key: "port", Value: shown(port, "-")})
	return map[string]any{"unit": unit, "port": port, "peer_count": res["peer_count"], "expected_peers": res["expected_peers"], "raw": res}, nil
}

func (o OpContext) wgUnit(ctx context.Context) string {
	info, _ := o.helperJSON(ctx, "info")
	return "wg-quick@" + shown(info["iface"], "wg0")
}

func serverDNSApply(ctx context.Context, op OpContext, _ none) (any, error) {
	res, err := op.order(ctx, order{action: "server_dns_apply", sorry: "Could not switch this server to its own DNS: "}, "server-dns-apply")
	if err != nil {
		return nil, err
	}
	op.forget("server-dns-status")
	op.logAction("server_dns_apply", "ok", field{Key: "backup", Value: shown(res["backup"], "-")})
	return map[string]any{"backup": str(res["backup"]), "raw": res}, nil
}

func certRenew(ctx context.Context, op OpContext, _ none) (any, error) {
	res, err := op.order(ctx, order{action: "cert_renew", sorry: "Certificate renewal failed: ", timeout: 330 * time.Second}, "cert-renew")
	if err != nil {
		return nil, err
	}
	changed, said := truthy(has(res, "changed", true)), "no"
	if changed {
		said = "yes"
	}
	op.dropState("cert-status")
	op.logAction("cert_renew", "ok", field{Key: "changed", Value: said})
	return map[string]any{"changed": changed, "raw": res}, nil
}

type certSettingsInput struct {
	Email      string `json:"email" def:""`
	Token      string `json:"token" def:""`
	ClearToken bool   `json:"clear_token" def:"false"`
}

func certSettingsSave(ctx context.Context, op OpContext, in certSettingsInput) (any, error) {
	token, argv := strings.TrimSpace(in.Token), []string{"cert-settings-save", "email=" + strings.TrimSpace(in.Email)}
	what := "kept"
	if token != "" {
		what = "replaced"
	}
	if in.ClearToken {
		argv, what = append(argv, "clear_token=1"), "removed"
	}
	res, err := op.order(ctx, order{action: "cert_settings", sorry: "Certificate settings not saved: ", status: 400, stdin: []byte(token)}, argv...)
	if err != nil {
		return nil, err
	}
	op.logAction("cert_settings", "ok", field{Key: "token", Value: what})
	op.dropState("cert-status")
	out := map[string]any{"token_configured": truthy(res["token_configured"]), "token_tested": false, "token_ok": false, "token_detail": "", "raw": res}
	if token != "" && truthy(res["token_configured"]) {
		t, err := op.helperJSON(ctx, "cert-token-test")
		if err != nil {
			t = map[string]any{"detail": err.Error()}
		}
		ok, unknown := truthy(t["ok"]), "unknown"
		if ok {
			unknown = ""
		}
		out["token_tested"], out["token_ok"], out["token_detail"] = true, ok, has(t, "detail", unknown)
	}
	return out, nil
}

func certTokenTest(ctx context.Context, op OpContext, _ none) (any, error) {
	t, err := op.order(ctx, order{sorry: "Token check failed: ", status: 400}, "cert-token-test")
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": truthy(t["ok"]), "detail": str(t["detail"])}, nil
}

type networkApplyInput struct {
	LAN    bool     `json:"lan_access"`
	C2C    bool     `json:"client_to_client"`
	Subnet string   `json:"lan_subnet" def:""`
	Split  []string `json:"split_clients" def:""`
	Exact  bool     `json:"exact" def:"false"`
}

func networkApply(ctx context.Context, op OpContext, in networkApplyInput) (any, error) {
	if !allValid(in.Split) {
		return nil, fail("invalid_client", "Invalid split client name.", 400)
	}
	res, err := op.netApply(ctx, in.LAN, in.C2C, strings.TrimSpace(in.Subnet), in.Split, in.Exact)
	if err != nil {
		op.logAction("net_apply", "error: "+err.Error())
		return nil, fail("helper_failed", "Could not apply network settings: "+err.Error(), 502)
	}
	changed, drop := texts(res["clients_changed"]), []string{"net"}
	for _, n := range changed {
		drop = append(drop, "client:"+n)
	}
	op.dropState(drop...)
	op.logAction("net_apply", "ok", field{Key: "before", Value: str(has(res, "before", "-"))},
		field{Key: "after", Value: str(has(res, "after", "-"))}, field{Key: "clients", Value: joined(changed)})
	c2c := truthy(res["client_to_client"]) || res["c2c_source"] == "app" || res["c2c_source"] == "wg0.conf"
	return map[string]any{
		"lan_access": truthy(res["lan_access"]), "lan_subnet": str(res["lan_subnet"]), "client_to_client": c2c,
		"after": str(res["after"]), "clients_changed": changed, "raw": res,
	}, nil
}

type testHostInput struct {
	Host string `json:"host"`
	Port string `json:"port"`
}

func networkTestHost(ctx context.Context, op OpContext, in testHostInput) (any, error) {
	host, port := strings.TrimSpace(in.Host), strings.TrimSpace(in.Port)
	res, err := op.helperJSON(ctx, "net-test-host", host, port)
	if err != nil {
		op.logAction("net_test", "error: "+err.Error(), field{Key: "host", Value: host}, field{Key: "port", Value: port})
		return nil, fail("test_failed", "Test failed: "+err.Error(), 400)
	}
	host, port = shown(has(res, "host", host), ""), shown(has(res, "port", port), "")
	result := "unreachable"
	if truthy(res["reachable"]) {
		result = "reachable"
	}
	op.logAction("net_test", result, field{Key: "host", Value: host}, field{Key: "port", Value: port})
	return map[string]any{"host": host, "port": port, "reachable": truthy(res["reachable"]), "detail": str(res["detail"]), "raw": res}, nil
}

func adoptC2C(ctx context.Context, op OpContext, in ackInput) (any, error) {
	if !in.Ack {
		return nil, fail("not_confirmed", "Tick the box to confirm adopting the hand-made rule.", 400)
	}
	res, err := op.order(ctx, order{action: "net_adopt_c2c", sorry: "Could not adopt the client-to-client rule: "}, "net-adopt-c2c")
	if err != nil {
		return nil, err
	}
	op.dropState("net")
	op.logAction("net_adopt_c2c", "ok", field{Key: "backup", Value: str(has(res, "backup", "-"))})
	return map[string]any{"backup": str(res["backup"]), "raw": res}, nil
}

func serverSettings(ctx context.Context, op OpContext, _ none) (any, error) {
	found, err := op.order(ctx, order{}, "server-settings")
	if err != nil {
		return nil, err
	}
	movingTo := ""
	if place := op.PCs.Next(); place != nil {
		movingTo = place.Endpoint
	}
	return map[string]any{
		"configured": found["configured"], "settings": found["settings"], "interfaces": orEmpty(found["interfaces"]),
		"published_port": has(found, "published_port", ""), "moving_to": movingTo,
	}, nil
}

// portMismatch is what to change when Docker passes on another UDP port than the VPN uses.
func (o OpContext) portMismatch(ctx context.Context) string {
	got, err := o.helperJSON(ctx, "server-settings")
	if err != nil {
		return ""
	}
	settings, _ := got["settings"].(map[string]any)
	published, port := shown(got["published_port"], ""), shown(settings["port"], "")
	if published == "" || published == port {
		return ""
	}
	return "Docker passes on UDP port " + published + ", but the VPN uses " + port + ". Set VPN_PORT=" + port +
		" in the .env file next to compose.yaml, then run: docker compose up -d"
}

type serverSetupInput struct {
	Host   string `json:"host"`
	LAN    string `json:"lan_interface"`
	Port   string `json:"port" def:"51820"`
	Subnet string `json:"subnet" def:""`
}

func serverSetup(ctx context.Context, op OpContext, in serverSetupInput) (any, error) {
	argv := []string{"server-init", "host=" + strings.TrimSpace(in.Host), "lan=" + strings.TrimSpace(in.LAN), "port=" + strings.TrimSpace(in.Port)}
	if subnet := strings.TrimSpace(in.Subnet); subnet != "" {
		argv = append(argv, "subnet="+subnet)
	}
	made, err := op.helperJSON(ctx, argv...)
	if err != nil {
		op.logAction("server_setup", "error: "+err.Error())
		return nil, fail("setup_failed", err.Error(), 400)
	}
	notes, port := []string{}, shown(made["port"], "")
	if truthy(made["firewall_opened"]) {
		notes = append(notes, "Opened UDP port "+port+" in this server's firewall (ufw).")
	}
	notes = append(notes, op.finishNewServer(ctx)...)
	op.logAction("server_setup", "ok", field{Key: "host", Value: in.Host}, field{Key: "port", Value: port}, field{Key: "address", Value: str(made["address"])})
	op.dropState()
	return map[string]any{"address": made["address"], "port": made["port"], "behind_router": truthy(made["behind_router"]), "notes": notes}, nil
}

// finishNewServer sets up the rest of a new VPN. It works without, so a failure is a note, not an error.
func (o OpContext) finishNewServer(ctx context.Context) []string {
	notes := []string{}
	for _, x := range [][2]string{
		{"net-apply", "Internet access for devices is not set up yet"},
		{"dns-setup", "DNS with ad blocking is not set up yet"},
		{"app-restart", "Restart OpsDesk once so that it also answers on the VPN address"},
	} {
		if err := o.helperRun(ctx, 300*time.Second, x[0]); err != nil {
			log.Printf("new server: %s failed: %v", x[0], err)
			notes = append(notes, x[1]+": "+err.Error())
		}
	}
	if note := o.portMismatch(ctx); note != "" {
		notes = append(notes, note)
	}
	return notes
}

func (o OpContext) helperRun(ctx context.Context, timeout time.Duration, argv ...string) error {
	ctx, stop := context.WithTimeout(ctx, timeout)
	defer stop()
	_, err := o.helperText(ctx, argv...)
	return err
}

type serverSaveInput struct {
	Host      string `json:"host"`
	Port      string `json:"port"`
	MTU       string `json:"mtu" def:"1420"`
	Keepalive string `json:"keepalive" def:""`
	Allowed   string `json:"client_allowed_ips" def:"0.0.0.0/0, ::/0"`
}

func serverSettingsSave(ctx context.Context, op OpContext, in serverSaveInput) (any, error) {
	argv := []string{"server-save"}
	for _, x := range [][2]string{{"host", in.Host}, {"port", in.Port}, {"mtu", in.MTU}, {"keepalive", in.Keepalive}, {"allowed", in.Allowed}} {
		argv = append(argv, x[0]+"="+strings.TrimSpace(x[1]))
	}
	res, err := op.helperJSON(ctx, argv...)
	if err != nil {
		op.logAction("server_settings", "error: "+err.Error())
		return nil, fail("invalid_settings", err.Error(), 400)
	}
	op.logAction("server_settings", "ok", field{Key: "host", Value: in.Host}, field{Key: "port", Value: in.Port})
	op.dropState()
	return map[string]any{"profiles_changed": orEmpty(res["profiles_changed"]), "port_note": op.portMismatch(ctx), "warnings": []string{}}, nil
}

// hasLAN is whether this server has a private network to give access to; a rented one usually has none. When
// the helper could not say, assume it has rather than hide the settings.
func hasLAN(st map[string]any) bool {
	return truthy(st["error"]) || truthy(st["lan_access"]) || truthy(st["lan_subnet"]) || truthy(st["default_lan_subnet"])
}

// onLAN is whether a device connects from the server's own LAN, so that it needs no way into it.
func onLAN(st map[string]any, endpoint string) bool {
	lan, err := netip.ParsePrefix(shown(st["lan_subnet"], str(st["default_lan_subnet"])))
	if err != nil || lan != lan.Masked() {
		return false
	}
	ip, err := netip.ParseAddr(strings.Trim(endpoint[:max(0, strings.LastIndex(endpoint, ":"))], "[]"))
	return err == nil && lan.Contains(ip)
}
