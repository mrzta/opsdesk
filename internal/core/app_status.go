package core

import (
	"context"
	"log"
	"maps"
	"time"
)

// What the Windows and Android apps show: version, health, devices by name and exit nodes. No addresses, keys or
// configs. This is the only thing an app token may read.

// RegisterAppStatus registers it.
func RegisterAppStatus(r *Registry) {
	define(r, "app.status", ModeRead, "Read health, device online state and exit nodes for the Windows and Android apps.", "",
		"version:str, server_name:str, health:dict[str, Any], alerts:list[dict[str, Any]], devices:list[dict[str, Any]], "+
			"exits:dict[str, Any], missing:list[str], me:dict[str, Any], tray:dict[str, Any] | None, tray_error:str",
		func(ctx context.Context, op OpContext, in appStatusInput) (any, error) {
			return AppStatus(ctx, op, in.NewestApp), nil
		})
}

type appStatusInput struct {
	NewestApp bool `json:"newest_app" def:"false"` // ask for the newest Windows app now
}

// AppStatus is shared by all callers for four seconds; only "me" is about the one who asks. With newest it asks
// for the newest Windows app now, at most twice a minute.
func AppStatus(ctx context.Context, op OpContext, newest bool) map[string]any {
	shared := op.Cache.Get(ctx, "app_status", 4*time.Second, func(ctx context.Context) (map[string]any, error) { return sharedStatus(ctx, op), nil })
	out := maps.Clone(shared)
	if op.AppToken != nil {
		op.onlyReached(ctx, op.AppToken.Device, out)
	}
	out["me"] = aboutMe(ctx, op)
	if newest {
		delete(out, "tray")
		app, said := op.Updates.RefreshApp(ctx, 30)
		if app != nil {
			out["tray"] = app
		}
		if said != "" {
			out["tray_error"] = said
		}
	}
	return out
}

// onlyReached takes the devices out that a device with a rule may not reach: it is not told that they are there.
func (o OpContext) onlyReached(ctx context.Context, device string, out map[string]any) {
	may := func(string) bool { return false }
	snap, err := o.Snapshot(ctx)
	if err == nil {
		clients := rows(snap["clients"])
		known, _ := o.Meta.Devices(ctx, snap, false)
		var r *rules
		if r, err = o.rules(ctx, clients, known); err == nil {
			if r.of(device) == nil {
				return
			}
			may = func(other string) bool { return other == device || r.may(device, other) }
		}
	}
	if err != nil {
		log.Printf("app status: cannot read the rules: %v", err)
	}
	devices := []map[string]any{}
	for _, d := range rows(out["devices"]) {
		if may(str(d["id"])) {
			devices = append(devices, d)
		}
	}
	exits, _ := out["exits"].(map[string]any)
	nodes, using := []map[string]any{}, map[string]any{}
	for _, n := range rows(exits["nodes"]) {
		if truthy(n["exit"]) || may(str(n["name"])) {
			nodes = append(nodes, n)
		}
	}
	for name, exit := range dict(exits["devices"]) {
		if may(name) {
			using[name] = exit
		}
	}
	out["devices"], out["exits"] = devices, map[string]any{"nodes": nodes, "devices": using}
}

func aboutMe(ctx context.Context, op OpContext) map[string]any {
	me := map[string]any{"device": "", "exit": "", "choices": []string{}, "direct": []string{}, "can_set_exit": false, "scope": ""}
	// direct_exit is only there when the device connects to an exit by itself, or did so the last time.
	tok := op.AppToken
	if tok == nil {
		return me
	}
	me["scope"] = tok.Scope
	if tok.Scope == "" {
		me["scope"] = "look"
	}
	if tok.Scope != "exit" && tok.Scope != "manage" || tok.Device == "" {
		return me
	}
	client, err := op.findClient(ctx, tok.Device)
	if err != nil {
		log.Printf("app status: cannot tell whose address this is: %v", err)
	}
	if client == nil || str(client["ip"]) != op.CallerIP {
		return me
	}
	me["device"], me["address"], me["person"] = tok.Device, client["ip"], str(op.Meta.Load()[tok.Device]["person"])
	if op.Straight { // the app on it takes over an exit that is chosen for it here
		op.Meta.HasApp(tok.Device, str(client["pubkey"]))
	}
	links, err := linksList(ctx, op)
	if err != nil {
		log.Printf("app status: cannot read the exit nodes: %v", err)
		return me
	}
	choices, direct := []string{}, []string{} // direct: those the device can connect to by itself
	for _, n := range rows(links["nodes"]) {
		name := str(n["name"])
		alone := byItself(links, name)
		if truthy(n["exit"]) && name != tok.Device && (alone || asInt64(n["lost"]) == 0) { // not itself, when it is an exit node
			choices = append(choices, name)
			if alone {
				direct = append(direct, name)
			}
		}
	}
	me["choices"], me["direct"] = choices, direct
	exits, _ := links["exits"].(map[string]any)
	which := "exit" // what this server does for it: older apps would take over a direct one again and again
	if goesDirect(links, tok.Device) {
		which = "direct_exit"
	}
	me[which] = str(exits[tok.Device])
	if which == "direct_exit" { // it sends these here and everything else to its exit, so it has to know when they change
		if networks, err := op.deviceNetworks(ctx, tok.Device); err == nil {
			me["networks"] = networks
		}
	}
	me["lan"] = op.sharing(ctx, tok.Device)
	if names, self, err := op.namesAnd(ctx, tok.Device); err == nil {
		me["names"], me["ending"], me["host"] = names, str(op.netStatus(ctx)["ending"]), self // host: what the others call this device
	}
	me["peers"], me["peer_to_peer"] = op.peersFor(ctx, tok.Device)
	said := op.Meta.Load()[tok.Device]
	_, me["peer_to_peer_said"] = said["peer_to_peer"]
	me["peer_local"] = str(said["peer_local"])
	me["ways"] = op.serverWays(ctx)
	me["can_set_exit"] = tok.Scope == "exit" || op.Accounts.TOTPEnabled()
	return me
}

func sharedStatus(ctx context.Context, op OpContext) map[string]any {
	// What could not be read. An app must show "unknown" for these: an empty list is not good news.
	missing := []string{}
	h := HealthStatus(ctx, op)
	detail := h.Detail
	if h.State == "unknown" { // its detail is an error's own text: that stays in OpsDesk's log
		detail = ""
		missing = append(missing, "health")
	}
	devices := []map[string]any{}
	list, err := clientRows(ctx, op, false, op.nowSecs())
	if err != nil {
		log.Printf("app status: cannot list the devices: %v", err)
		missing = append(missing, "devices")
	}
	for _, d := range list {
		name, tone := str(d["display"]), "idle"
		if name == "" {
			name = str(d["name"])
		}
		if truthy(d["online"]) {
			tone = "ok"
		}
		devices = append(devices, map[string]any{
			"id": d["name"], "name": name, "online": truthy(d["online"]), "state": d["state"], "tone": tone,
			"label": d["state_text"], "managed": false,
		})
	}
	nodes, exits := []map[string]any{}, any(map[string]any{})
	if links, err := linksList(ctx, op); err != nil {
		log.Printf("app status: cannot read the exit nodes: %v", err)
		missing = append(missing, "exits")
	} else {
		exits = links["exits"]
		for _, n := range rows(links["nodes"]) {
			nodes = append(nodes, map[string]any{"name": n["name"], "exit": truthy(n["exit"]), "lost": asInt64(n["lost"])})
		}
	}
	out := map[string]any{
		"version": op.Config.Version, "server_name": op.Config.ServerName,
		"health":  map[string]any{"state": h.State, "label": h.Label, "detail": detail},
		"alerts":  []any{}, // apps before 4.0 expect it
		"devices": devices, "exits": map[string]any{"nodes": nodes, "devices": exits}, "missing": missing,
	}
	if app, ok := op.Updates.Load().Last["tray"].(map[string]any); ok && str(app["version"]) != "" && str(app["url"]) != "" {
		out["tray"] = map[string]any{"version": app["version"], "url": app["url"]}
	}
	return out
}
