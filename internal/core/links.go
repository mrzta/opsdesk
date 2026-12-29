package core

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"strings"

	"github.com/mrzta/opsdesk/internal/apptokens"
)

// Exit nodes, and which device uses which. Public VPNs are added in providers.go; servers linked by OpsDesk
// before 4.0 keep working. A device keeps its way to the networks behind the VPN whatever exit it uses. This
// server is never listed as an exit: going out here is what a full tunnel does.

// RegisterLinks registers the exit nodes and choosing one.
func RegisterLinks(r *Registry) {
	define(r, "links.list", ModeRead, "Exit nodes, the LANs they carry, and which device uses which exit.", "helper_failed",
		"nodes:list[dict[str, Any]], exits:dict[str, str], lans:list[dict[str, Any]], own:list[str], fallback:list[str], "+
			"home:list[str], dns:dict[str, dict[str, Any]], devices:list[dict[str, Any]]",
		func(ctx context.Context, op OpContext, _ struct{}) (any, error) { return linksList(ctx, op) })
	define(r, "links.set_exit", ModeWrite, "Send one device's internet out through an exit node, or (no node) through this server again.",
		"not_found is_server helper_failed", "device:str, node:str, new_config:bool, by_itself:bool",
		func(ctx context.Context, op OpContext, in setExitInput) (any, error) { return setExit(ctx, op, in) })
	define(r, "app.set_exit", ModeWrite, "Let an exit-scoped app token choose its own device's exit node.",
		"forbidden not_found helper_failed", "exit:str, device:str, new_config:bool, address:str",
		func(ctx context.Context, op OpContext, in appSetExitInput) (any, error) {
			return AppSetExit(ctx, op, in.Exit)
		})
}

var notGlobal = func() []netip.Prefix {
	var out []netip.Prefix
	for text := range strings.FieldsSeq(`0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12
		192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4
		::/127 ::ffff:0:0/96 64:ff9b:1::/48 100::/64 2001::/23 2001:db8::/32 2002::/16 3fff::/20 fc00::/7 fe80::/10`) {
		out = append(out, netip.MustParsePrefix(text))
	}
	return out
}()

// exitAddress is the address the exit node itself comes from. Its internet leaves there too. Nobody is asked.
func (o OpContext) exitAddress(ctx context.Context, node string) string {
	if node == "" {
		return ""
	}
	client, err := o.findClient(ctx, node)
	if err != nil || client == nil || str(client["pubkey"]) == "" {
		return ""
	}
	snap, err := o.Snapshot(ctx)
	if err != nil {
		return ""
	}
	for _, p := range rows(snap["peers"]) {
		if p["pubkey"] != client["pubkey"] {
			continue
		}
		endpoint := str(p["endpoint"])
		ip, err := netip.ParseAddr(strings.Trim(endpoint[:max(0, strings.LastIndex(endpoint, ":"))], "[]"))
		if err != nil || slices.ContainsFunc(notGlobal, func(n netip.Prefix) bool { return n.Contains(ip) }) {
			return ""
		}
		return ip.String()
	}
	return ""
}

func (o OpContext) linksStatus(ctx context.Context) (map[string]any, error) {
	st, err := o.helperJSON(ctx, "links-status")
	if err != nil {
		return nil, fail("helper_failed", "Could not read the exit nodes: "+err.Error(), 502)
	}
	return st, nil
}

// dnsLines says for each device that goes out through an exit now whether its DNS leaves there too, or why not.
func dnsLines(st map[string]any) map[string]any {
	out := map[string]any{}
	exits, _ := st["exits"].(map[string]any)
	dns, _ := st["dns"].(map[string]any)
	for device, v := range dns {
		x, _ := v.(map[string]any)
		node, own := str(exits[device]), strings.Join(texts(x["servers"]), ", ")
		text := ""
		switch x["state"] {
		case "ok":
			text = "DNS leaves through " + node + " too"
		case "direct":
			text = "It connects to " + node + " by itself. This server carries none of its internet and none of its DNS"
		case "own":
			text = "DNS does not only leave through " + node + ": " + own + " is your own DNS server, and it looks names up from where it is"
		case "device":
			text = "Its config names no DNS server, so it may ask the network it is on"
			if own != "" {
				text = "Its own config asks " + own + " for names, not OpsDesk's DNS, so they are looked up from there"
			}
		case "off":
			text = "OpsDesk's own DNS is off, so DNS leaves wherever the device's DNS server is"
		case "down":
			text = "No names: the DNS for " + node + " did not start. OpsDesk keeps trying"
		case "ipv6":
			text = "No names: your DNS servers only have IPv6 addresses, which can't be asked through " + node
		}
		out[device] = map[string]any{"ok": x["state"] == "ok" || x["state"] == "direct", "text": text}
		if x["state"] == "direct" {
			out[device].(map[string]any)["direct"] = true
		}
	}
	return out
}

// goesDirect is whether links-status says that the device connects to its exit by itself.
func goesDirect(st map[string]any, device string) bool {
	dns, _ := st["dns"].(map[string]any)
	x, _ := dns[device].(map[string]any)
	return x["state"] == "direct" || truthy(x["direct"])
}

func orEmpty(v any) any {
	if v == nil {
		return []any{}
	}
	return v
}

func linksList(ctx context.Context, op OpContext) (map[string]any, error) {
	st, err := op.linksStatus(ctx)
	if err != nil {
		return nil, err
	}
	snap, err := op.Snapshot(ctx)
	if err != nil {
		return nil, helperFailed(err)
	}
	split, why := map[string]bool{}, op.Providers.notes()
	user, password := op.Providers.account(op.Providers.load())
	for _, x := range rows(op.netStatus(ctx)["split_clients"]) {
		split[str(x["name"])] = true
	}
	nodes, servers := []map[string]any{}, map[string]bool{}
	for _, n := range rows(st["nodes"]) {
		name := str(n["name"])
		servers[name] = truthy(n["exit"]) // one that only shares its network is a device like any other
		n["problem"], n["address"] = why[name], op.exitAddress(ctx, name)
		if n["provider"] == "pia" && (user == "" || password == "") {
			n["problem"] = accountGone
		}
		nodes = append(nodes, n)
	}
	exits := map[string]any{}
	if given, ok := st["exits"].(map[string]any); ok {
		exits = given
	}
	devices := []map[string]any{}
	for _, c := range rows(snap["clients"]) {
		if name := str(c["name"]); !servers[name] {
			devices = append(devices, map[string]any{"name": name, "full": !split[name]})
		}
	}
	return map[string]any{
		"nodes": nodes, "exits": exits, "lans": orEmpty(st["lans"]), "own": orEmpty(st["own"]),
		"fallback": orEmpty(st["fallback"]), "home": orEmpty(st["home"]), "dns": dnsLines(st), "devices": devices,
	}, nil
}

type setExitInput struct {
	Device string `json:"device"`
	Node   string `json:"node" def:""`
	// While the node does not answer: this server, or no internet; null leaves it as it is.
	Fallback *bool `json:"fallback" def:"null" type:"bool | None"`
}

// ownDevice refuses a token that may not choose an exit, or that does not come from its own device.
func (o OpContext) ownDevice(ctx context.Context, device string) error {
	tok := o.AppToken
	if tok == nil {
		return nil
	}
	if tok.Scope != "exit" && tok.Scope != "manage" {
		return fail("forbidden", "This app token cannot set an exit node.", 403)
	}
	var client map[string]any
	if tok.Device != "" {
		var err error
		if client, err = o.findClient(ctx, tok.Device); err != nil {
			return helperFailed(err)
		}
	}
	if client == nil || str(client["ip"]) != o.CallerIP {
		return fail("forbidden", "This app token is not from its own device.", 403)
	}
	if device != tok.Device {
		return fail("forbidden", "This app token can only set its own device.", 403)
	}
	return nil
}

func setExit(ctx context.Context, op OpContext, in setExitInput) (map[string]any, error) {
	if err := op.ownDevice(ctx, in.Device); err != nil {
		return nil, err
	}
	client, err := op.findClient(ctx, in.Device)
	if err != nil {
		return nil, helperFailed(err)
	}
	if client == nil {
		return nil, fail("not_found", "Client not found.", 404)
	}
	straight := false
	if in.Node != "" {
		st, err := op.linksStatus(ctx)
		if err != nil {
			return nil, err
		}
		// Chosen on the page for a device with the app: this server closes first, and the app connects there by itself.
		// Until it does the device has no internet, rather than going out through this server.
		straight = op.AppToken == nil && (in.Fallback == nil || !*in.Fallback) && byItself(st, in.Node) && op.Meta.hasApp(in.Device, str(client["pubkey"]))
		if slices.ContainsFunc(rows(st["nodes"]), func(n map[string]any) bool { return n["name"] == in.Device && truthy(n["exit"]) }) {
			return nil, fail("is_server", in.Device+" is an exit node itself, so it can't go out through another one.", 400)
		}
	}
	if err := op.Providers.LockDirect(ctx, op.Helper); err != nil { // first, or it would undo this choice later
		return nil, fail("helper_failed", err.Error(), 502)
	}
	rewrite := false
	if straight {
		_, err = op.helperJSON(ctx, "exit-direct", in.Device, in.Node)
	} else {
		rewrite, err = op.changeExit(ctx, in, str(client["pubkey"]))
	}
	op.dropState("client:"+in.Device, "net")
	if err != nil {
		node := in.Node
		if node == "" {
			node = "-"
		}
		op.logFor("exit_node", in.Device, "error: "+err.Error(), field{Key: "node", Value: node})
		return nil, fail("helper_failed", err.Error(), 400)
	}
	node := in.Node // its app follows when this is one it can reach by itself
	if node == "" {
		node = "this server"
	}
	said := []field{{Key: "node", Value: node}}
	if in.Fallback != nil {
		down := "blocked"
		if *in.Fallback {
			down = "this server"
		}
		said = append(said, field{Key: "if_down", Value: down})
	}
	if straight {
		said = append(said, field{Key: "how", Value: "direct"})
	}
	op.logFor("exit_node", in.Device, "", said...)
	return map[string]any{"device": in.Device, "node": in.Node, "new_config": rewrite, "by_itself": straight}, nil
}

// changeExit sets the exit. A device whose saved config only sends VPN traffic here is also made to send
// everything: both or neither, so that it is never left with half of the change.
func (o OpContext) changeExit(ctx context.Context, in setExitInput, pubkey string) (rewrite bool, err error) {
	allowed := ""
	var before map[string]any
	if in.Node != "" {
		for _, x := range rows(o.netStatus(ctx)["split_clients"]) {
			if x["name"] == in.Device {
				rewrite, allowed = true, str(x["allowed"])
			}
		}
		if rewrite {
			if before, err = o.linksStatus(ctx); err != nil {
				return false, err
			}
		}
	}
	argv := []string{"exit-set", in.Device}
	if in.Node != "" {
		argv = append(argv, in.Node)
		if in.Fallback != nil {
			argv = append(argv, homeOrBlock(*in.Fallback))
		}
	}
	if _, err = o.helperJSON(ctx, argv...); err != nil || !rewrite {
		return false, err
	}
	if _, err = o.helperJSON(ctx, "client-allowed", in.Device, "0.0.0.0/0,::/0"); err == nil {
		o.Meta.SetTunnel(in.Device, "full", "set", pubkey)
		return true, nil
	}
	exits, _ := before["exits"].(map[string]any)
	argv = []string{"exit-set", in.Device}
	if node := str(exits[in.Device]); node != "" {
		argv = append(argv, node, homeOrBlock(slices.Contains(texts(before["fallback"]), in.Device)))
	}
	undo := [][]string{argv}
	if allowed != "" {
		undo = append(undo, []string{"client-allowed", in.Device, strings.ReplaceAll(allowed, " ", "")})
	}
	for _, argv := range undo {
		if _, failed := o.helperJSON(ctx, argv...); failed != nil {
			log.Printf("the failed exit node change of %s could not be undone: %v", in.Device, failed)
		}
	}
	return false, err
}

func homeOrBlock(home bool) string {
	if home {
		return "home"
	}
	return "block"
}

type appSetExitInput struct {
	Exit string `json:"exit" def:""`
}

// AppSetExit lets an app choose the exit of the device its token belongs to.
func AppSetExit(ctx context.Context, op OpContext, node string) (map[string]any, error) {
	tok := op.AppToken
	if tok == nil {
		return nil, fail("forbidden", "This operation requires an app token.", 403)
	}
	if tok.Scope != "exit" && tok.Scope != "manage" {
		return nil, fail("forbidden", "This app token cannot set an exit node.", 403)
	}
	if node = strings.TrimSpace(node); node != "" {
		st, err := op.linksStatus(ctx)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(rows(st["nodes"]), func(n map[string]any) bool { return n["name"] == node && truthy(n["exit"]) }) {
			return nil, fail("not_found", "That exit node does not exist.", 404)
		}
	}
	if !op.AppTokens.TakeExitChange(tok.ID) {
		return nil, fail("rate_limited", "Too many exit changes.", 429)
	}
	done, err := setExit(ctx, op, setExitInput{Device: tok.Device, Node: node})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"exit": node, "device": tok.Device, "new_config": done["new_config"], "address": op.exitAddress(ctx, node),
	}, nil
}

// DirectExit is what the device needs to connect to its exit node by itself, or nil when that node is only
// reached through this server. From then on this server carries nothing of it but the networks behind the VPN: that
// is so before the device gets the answer.
//
// oneTunnel: it is a phone, whose one tunnel has the exit and this server as its ends.
func DirectExit(ctx context.Context, op OpContext, node, publicKey string, oneTunnel bool) (map[string]any, error) {
	st, err := op.linksStatus(ctx)
	if err != nil {
		return nil, err
	}
	if !byItself(st, node) {
		return nil, nil
	}
	device := op.AppToken.Device
	if !op.AppTokens.TakeExitChange(op.AppToken.ID) {
		return nil, fail("rate_limited", "Too many exit changes.", 429)
	}
	networks, err := op.deviceNetworks(ctx, device)
	if err != nil {
		return nil, err
	}
	link, err := op.Providers.connectDirectly(ctx, node, publicKey)
	if err != nil {
		return nil, err
	}
	how := []field{{Key: "node", Value: node}, {Key: "how", Value: "direct"}}
	args := []string{"exit-direct", device, node}
	if oneTunnel {
		args = append(args, link.Address)
	}
	if _, err := op.helperJSON(ctx, args...); err != nil {
		op.logFor("exit_node", device, "error: "+err.Error(), how...)
		return nil, fail("helper_failed", err.Error(), 400)
	}
	op.dropState("client:"+device, "net")
	op.logFor("exit_node", device, "", how...)
	return map[string]any{
		"name": node, "public_key": link.Pub, "endpoint": link.Endpoint, "address": link.Address,
		"dns": []string{link.Ask}, "networks": networks,
	}, nil
}

// deviceNetworks is what a device that goes out by itself still sends here: the VPN, then the networks behind it that it
// may reach.
func (o OpContext) deviceNetworks(ctx context.Context, device string) ([]string, error) {
	st := o.netStatus(ctx)
	unknown := fail("helper_failed", "Could not read the VPN's network.", 502)
	vpn, err := netip.ParsePrefix(str(st["wg_subnet"]))
	if err != nil {
		return nil, unknown
	}
	links, err := linksList(ctx, o)
	if err != nil {
		return nil, err
	}
	var lans []string
	for _, n := range rows(links["nodes"]) {
		who, only := n["for"].([]any) // no list: everybody
		if n["name"] != device && (!only || slices.Contains(who, any(device))) {
			lans = append(lans, texts(n["lans"])...)
		}
	}
	if truthy(st["lan_access"]) && truthy(st["lan_subnet"]) {
		lans = append(lans, str(st["lan_subnet"]))
	}
	slices.Sort(lans)
	out := []string{vpn.Masked().String()}
	for _, lan := range lans {
		n, err := netip.ParsePrefix(lan)
		if err != nil {
			return nil, unknown
		}
		// One size wider than it is: on that network itself, the device's direct way to it stays the first.
		if n.Bits() > 16 {
			n = netip.PrefixFrom(n.Addr(), n.Bits()-1)
		}
		if text := n.Masked().String(); !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	return out, nil
}

// OnlyVPN is whether a device's config sends nothing here but traffic for the VPN's own networks.
func OnlyVPN(ctx context.Context, op OpContext, device string) bool {
	return slices.ContainsFunc(rows(op.netStatus(ctx)["split_clients"]), func(x map[string]any) bool { return x["name"] == device })
}

// DeviceToken stands for a VPN device that asks for itself, known by its address alone. It may do no more than
// an app token that chooses this one device's exit.
func DeviceToken(name string) *apptokens.Token {
	return &apptokens.Token{ID: fmt.Sprintf("device:%s", name), Name: name, Scope: "exit", Device: name}
}

// DeviceAt is the name of the device with this VPN address; one that is switched off is nobody.
func DeviceAt(ctx context.Context, op OpContext, ip string) string {
	snap, err := op.Snapshot(ctx)
	if err != nil {
		return ""
	}
	for _, c := range rows(snap["clients"]) {
		if on, told := c["enabled"]; str(c["ip"]) == ip && ip != "" && (!told || truthy(on)) {
			return str(c["name"])
		}
	}
	return ""
}
