package core

import (
	"context"
	"encoding/json"
	"log"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Every device has a name that the others can use instead of its address: lenovo, and the ending that the owner chose (names_ending.go).
// It comes from what the device is called on the page. More names can be added by hand, for a printer or a disk in a shared network. The server's DNS answers
// them (internal/root/names.go); an app that goes straight to an exit node, where names are asked, gets them as a list.

// RegisterNames registers the names that are added by hand.
func RegisterNames(r *Registry) {
	shape := "names:list[dict[str, Any]], ending:str, alone:bool, clashes:list[dict[str, str]]"
	define(r, "names.list", ModeRead, "List the names that were added by hand, for devices behind the VPN.", "", shape, listNames)
	define(r, "names.ending", ModeWrite, "Choose what all names end in, like vpn.example.com. Empty: there are no names.", "invalid_ending helper_failed", shape, setEnding)
	define(r, "names.set", ModeWrite, "Give a private address a name, or change it.", "no_ending invalid_name invalid_address name_taken helper_failed", shape, setName)
	define(r, "names.remove", ModeWrite, "Remove a name that was added by hand.", "not_found helper_failed", shape, removeName)
}

var (
	labelRe    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	notInLabel = regexp.MustCompile(`[^a-z0-9]+`)
)

// label is a name as the DNS can have it, or "".
func label(text string) string {
	text = notInLabel.ReplaceAllString(strings.ToLower(text), "-")
	return strings.Trim(text[:min(len(text), 40)], "-")
}

// hostNames gives each device its name: what it is called, else its short name, else that with a number. The older device
// keeps a name that two want. server is the address that devices connect to: no device may take that name from them.
func hostNames(clients []map[string]any, known map[string]map[string]any, own map[string]string, ending, server string) map[string]string {
	out, taken := map[string]string{}, map[string]bool{"localhost": true}
	if name, ours := strings.CutSuffix(strings.ToLower(server), "."+ending); ours {
		taken[name] = true
	}
	for name := range own {
		taken[name] = true
	}
	for _, c := range clients {
		device := str(c["name"])
		e := known[device]
		called, _ := strings.CutSuffix(str(e["display_name"]), " ("+str(e["person"])+")")
		host := label(called)
		if host == "" || taken[host] {
			host = label(device)
		}
		if host == "" {
			host = "device"
		}
		for base, i := host, 2; taken[host]; i++ {
			host = base + "-" + strconv.Itoa(i)
		}
		out[device], taken[host] = host, true
	}
	return out
}

func ownNames(st map[string]any) map[string]string {
	out := map[string]string{}
	for name, address := range dict(st["own_names"]) {
		out[name] = str(address)
	}
	return out
}

// serverHost is the address that devices connect to, or "".
func (o OpContext) serverHost(ctx context.Context) string {
	settings, err := o.helperJSON(ctx, "server-settings")
	if err != nil {
		return ""
	}
	return str(settings["host"])
}

// newNames is what changes besides the devices: what was added by hand, or the ending.
type newNames struct {
	own    map[string]string // nil: as it is
	ending *string           // nil: as it is
	alone  bool
}

// tellNames gives the server's DNS the names, and its firewall what each device may reach. Doing it twice changes nothing.
func (o OpContext) tellNames(ctx context.Context, change newNames) error {
	o.Meta.telling.Lock()
	defer o.Meta.telling.Unlock()
	snap, err := o.Snapshot(ctx)
	if err != nil {
		return err
	}
	clients := rows(snap["clients"])
	known, _ := o.Meta.Devices(ctx, snap, false)
	given, st := map[string]any{}, o.netStatus(ctx)
	own, ending := change.own, str(st["ending"])
	if own != nil {
		given["own"] = own
	} else {
		own = ownNames(st)
	}
	if change.ending != nil {
		ending = *change.ending
		given["ending"], given["alone"] = ending, change.alone
	}
	r, err := o.rules(ctx, clients, known)
	if err == nil {
		err = o.forgetGone(r)
	}
	if err != nil {
		return err
	}
	hosts, names, reach := hostNames(clients, known, own, ending, o.serverHost(ctx)), map[string]string{}, map[string][]string{}
	for _, c := range clients {
		device := str(c["name"])
		if ip := str(c["ip"]); ip != "" {
			names[hosts[device]] = ip
		}
		if words := r.words(device); words != nil {
			reach[device] = words
		}
	}
	given["names"], given["reach"] = names, reach
	was := o.Hidden.Rules()
	o.hideNames(ctx, r, names, own, ending)
	body, err := json.Marshal(given)
	if err != nil {
		return err
	}
	if _, err = o.helperTold(ctx, body, "names-set"); err == nil {
		o.dropState("net")
	} else {
		o.Hidden.Set(was)
	}
	return err
}

// followNames is that after a change of the devices. When it does not work, the next minute does it.
func (o OpContext) followNames(ctx context.Context) {
	if err := o.tellNames(ctx, newNames{}); err != nil {
		log.Printf("the names of the devices did not follow: %v", err)
	}
}

// FollowNames is that for a server that has just started.
func FollowNames(ctx context.Context, op OpContext) { op.followNames(ctx) }

// OwnAddress is the address of this server in the VPN, if there is one.
func OwnAddress(ctx context.Context, op OpContext) netip.Addr {
	vpn, err := netip.ParsePrefix(str(op.netStatus(ctx)["wg_subnet"]))
	if err != nil {
		return netip.Addr{}
	}
	return vpn.Masked().Addr().Next()
}

// namesNow is what the page shows of it.
func (o OpContext) namesNow(ctx context.Context) (map[string]any, error) {
	o.dropState("net")
	st := o.netStatus(ctx)
	own, ending, alone, out, full := ownNames(st), str(st["ending"]), truthy(st["ending_alone"]), []map[string]any{}, []string{}
	for _, name := range slices.Sorted(maps.Keys(own)) {
		out = append(out, map[string]any{"name": name, "address": own[name]})
		full = append(full, name+"."+ending)
	}
	twice := []clash{}
	if ending != "" && !alone {
		snap, err := o.Snapshot(ctx)
		if err != nil {
			return nil, helperFailed(err)
		}
		clients := rows(snap["clients"])
		known, _ := o.Meta.Devices(ctx, snap, false)
		for _, host := range hostNames(clients, known, own, ending, o.serverHost(ctx)) {
			full = append(full, host+"."+ending)
		}
		slices.Sort(full)
		twice = clashes(ctx, slices.Compact(full), publicDNS)
	}
	return map[string]any{"names": out, "ending": ending, "alone": alone, "clashes": twice}, nil
}

func listNames(ctx context.Context, op OpContext, _ noInput) (any, error) { return op.namesNow(ctx) }

type endingInput struct {
	Ending string `json:"ending"`
}

func setEnding(ctx context.Context, op OpContext, in endingInput) (any, error) {
	ending, alone, err := goodEnding(in.Ending)
	if err != nil {
		return nil, err
	}
	if err := op.tellNames(ctx, newNames{ending: &ending, alone: alone}); err != nil {
		return nil, helperFailed(err)
	}
	op.Log("names_ending", "ok", field{Key: "ending", Value: shown(ending, "(none)")})
	return op.namesNow(ctx)
}

type nameSetInput struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

func setName(ctx context.Context, op OpContext, in nameSetInput) (any, error) {
	st := op.netStatus(ctx)
	ending := str(st["ending"])
	if ending == "" {
		return nil, fail("no_ending", "Choose first what the names end in.", 409)
	}
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(in.Name)), "."+ending)
	if !labelRe.MatchString(name) || name == "localhost" {
		return nil, fail("invalid_name", "Use letters, digits and hyphens, like printer.", 400)
	}
	address, err := netip.ParseAddr(strings.TrimSpace(in.Address))
	if err != nil || !address.Is4() || !address.IsPrivate() {
		return nil, fail("invalid_address", "Type the address in your own network, like 192.168.1.20. Addresses of the internet can't have a name here.", 400)
	}
	snap, err := op.Snapshot(ctx)
	if err != nil {
		return nil, helperFailed(err)
	}
	own, clients := ownNames(st), rows(snap["clients"])
	known, _ := op.Meta.Devices(ctx, snap, false)
	if own[name] == "" {
		if server := op.serverHost(ctx); strings.EqualFold(name+"."+ending, server) {
			return nil, fail("name_taken", server+" is the address of this server.", 409)
		}
		for device, host := range hostNames(clients, known, own, ending, "") {
			if host == name {
				return nil, fail("name_taken", shown(known[device]["display_name"], device)+" has this name already.", 409)
			}
		}
	}
	own[name] = address.String()
	if err := op.tellNames(ctx, newNames{own: own}); err != nil {
		return nil, helperFailed(err)
	}
	op.logFor("name_set", name, "ok", field{Key: "address", Value: own[name]})
	return op.namesNow(ctx)
}

func removeName(ctx context.Context, op OpContext, in nameInput) (any, error) {
	own := ownNames(op.netStatus(ctx))
	if own[in.Name] == "" {
		return nil, fail("not_found", "There is no such name.", 404)
	}
	delete(own, in.Name)
	if err := op.tellNames(ctx, newNames{own: own}); err != nil {
		return nil, helperFailed(err)
	}
	op.logFor("name_remove", in.Name, "ok")
	return op.namesNow(ctx)
}

// namesFor are the names that a device can use: of the devices that it may reach, and what was added by hand in a network that it reaches.
func (o OpContext) namesFor(ctx context.Context, device string) ([]map[string]any, error) {
	names, _, err := o.namesAnd(ctx, device)
	return names, err
}

// namesAnd is namesFor, and the name of the device itself: "" without an ending, or for a device that is not there.
func (o OpContext) namesAnd(ctx context.Context, device string) (names []map[string]any, self string, err error) {
	snap, err := o.Snapshot(ctx)
	if err != nil {
		return nil, "", err
	}
	st, clients := o.netStatus(ctx), rows(snap["clients"])
	known, _ := o.Meta.Devices(ctx, snap, false)
	r, err := o.rules(ctx, clients, known)
	if err != nil {
		return nil, "", err
	}
	own, person, ending := ownNames(st), str(known[device]["person"]), str(st["ending"])
	hosts, out := hostNames(clients, known, own, ending, o.serverHost(ctx)), []map[string]any{}
	full := func(name string) string { // without an ending there is only the address
		if ending == "" {
			return ""
		}
		return name + "." + ending
	}
	if hosts[device] != "" {
		self = full(hosts[device])
	}
	reached := map[string]bool{}
	for _, c := range clients {
		name, e := str(c["name"]), known[str(c["name"])]
		if name == device || !truthy(c["enabled"]) || str(c["ip"]) == "" || !r.may(device, name) {
			continue
		}
		reached[str(c["ip"])] = true
		called, _ := strings.CutSuffix(shown(e["display_name"], name), " ("+person+")")
		// Whose it is and whether it is there now: an app shows its devices as a list, and not only their names.
		out = append(out, map[string]any{"name": full(hosts[name]), "address": c["ip"], "device": called,
			"person": str(e["person"]), "online": truthy(c["online"])})
	}
	if ending == "" {
		return out, self, nil
	}
	networks, err := o.deviceNetworks(ctx, device)
	if err != nil {
		return nil, "", err
	}
	if f, there := offerOf(known[device]); there { // this PC is on it itself
		networks = append(networks, f.Net)
	}
	for _, name := range slices.Sorted(maps.Keys(own)) {
		address, err := netip.ParseAddr(own[name])
		if err != nil {
			continue
		}
		in := func(text string) bool { n, err := netip.ParsePrefix(text); return err == nil && n.Contains(address) }
		// The first is the VPN itself: there only who is reached counts.
		if vpn := in(networks[0]); vpn && reached[own[name]] || !vpn && slices.ContainsFunc(networks[1:], in) {
			out = append(out, map[string]any{"name": full(name), "address": own[name], "device": ""})
		}
	}
	return out, self, nil
}
