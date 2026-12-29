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

// Every device has a name that the others can use instead of its address: lenovo.internal. It comes from what the device is
// called on the page. More names can be added by hand, for a printer or a disk in a shared network. The server's DNS answers
// them (internal/root/names.go); an app that goes straight to an exit node, where names are asked, gets them as a list.

const zone = "internal"

// RegisterNames registers the names that are added by hand.
func RegisterNames(r *Registry) {
	shape := "names:list[dict[str, Any]], ending:str"
	define(r, "names.list", ModeRead, "List the names that were added by hand, for devices behind the VPN.", "", shape, listNames)
	define(r, "names.set", ModeWrite, "Give a private address a name, or change it.", "invalid_name invalid_address name_taken helper_failed", shape, setName)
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
// keeps a name that two want.
func hostNames(clients []map[string]any, known map[string]map[string]any, own map[string]string) map[string]string {
	out, taken := map[string]string{}, map[string]bool{"localhost": true}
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

// tellNames gives the server's DNS the names, and its firewall who belongs together. own: what was added by hand, nil for as
// it is. Doing it twice changes nothing.
func (o OpContext) tellNames(ctx context.Context, own map[string]string) error {
	snap, err := o.Snapshot(ctx)
	if err != nil {
		return err
	}
	clients := rows(snap["clients"])
	known, _ := o.Meta.Devices(ctx, clients, false)
	given := map[string]any{}
	if own != nil {
		given["own"] = own
	} else {
		own = ownNames(o.netStatus(ctx))
	}
	hosts, names, groups := hostNames(clients, known, own), map[string]string{}, map[string][]string{}
	for _, c := range clients {
		device := str(c["name"])
		if ip := str(c["ip"]); ip != "" {
			names[hosts[device]] = ip
		}
		if person := str(known[device]["person"]); person != "" {
			groups[person] = append(groups[person], device)
		}
	}
	together := [][]string{}
	for _, person := range slices.Sorted(maps.Keys(groups)) {
		if len(groups[person]) > 1 {
			together = append(together, groups[person])
		}
	}
	given["names"], given["groups"] = names, together
	body, err := json.Marshal(given)
	if err != nil {
		return err
	}
	if _, err = o.helperTold(ctx, body, "names-set"); err == nil {
		o.dropState("net")
	}
	return err
}

// followNames is that after a change of the devices. When it does not work, the next minute does it.
func (o OpContext) followNames(ctx context.Context) {
	if err := o.tellNames(ctx, nil); err != nil {
		log.Printf("the names of the devices did not follow: %v", err)
	}
}

func namesOut(own map[string]string) map[string]any {
	out := []map[string]any{}
	for _, name := range slices.Sorted(maps.Keys(own)) {
		out = append(out, map[string]any{"name": name, "address": own[name]})
	}
	return map[string]any{"names": out, "ending": zone}
}

func listNames(ctx context.Context, op OpContext, _ noInput) (any, error) {
	return namesOut(ownNames(op.netStatus(ctx))), nil
}

type nameSetInput struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

func setName(ctx context.Context, op OpContext, in nameSetInput) (any, error) {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(in.Name)), "."+zone)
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
	own := ownNames(op.netStatus(ctx))
	clients := rows(snap["clients"])
	known, _ := op.Meta.Devices(ctx, clients, false)
	if own[name] == "" {
		for device, host := range hostNames(clients, known, own) {
			if host == name {
				return nil, fail("name_taken", shown(known[device]["display_name"], device)+" has this name already.", 409)
			}
		}
	}
	own[name] = address.String()
	if err := op.tellNames(ctx, own); err != nil {
		return nil, helperFailed(err)
	}
	op.logFor("name_set", name, "ok", field{Key: "address", Value: own[name]})
	return namesOut(own), nil
}

func removeName(ctx context.Context, op OpContext, in nameInput) (any, error) {
	own := ownNames(op.netStatus(ctx))
	if own[in.Name] == "" {
		return nil, fail("not_found", "There is no such name.", 404)
	}
	delete(own, in.Name)
	if err := op.tellNames(ctx, own); err != nil {
		return nil, helperFailed(err)
	}
	op.logFor("name_remove", in.Name, "ok")
	return namesOut(own), nil
}

// namesFor are the names that a device can use: its person's other devices, all of them when devices reach each other, and
// what was added by hand in a network that it reaches.
func (o OpContext) namesFor(ctx context.Context, device string) ([]map[string]any, error) {
	snap, err := o.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	st, clients := o.netStatus(ctx), rows(snap["clients"])
	known, _ := o.Meta.Devices(ctx, clients, false)
	own, person := ownNames(st), str(known[device]["person"])
	hosts, out := hostNames(clients, known, own), []map[string]any{}
	reached := map[string]bool{}
	for _, c := range clients {
		name, e := str(c["name"]), known[str(c["name"])]
		if name == device || !truthy(c["enabled"]) || str(c["ip"]) == "" || !truthy(st["client_to_client"]) && (person == "" || str(e["person"]) != person) {
			continue
		}
		reached[str(c["ip"])] = true
		called, _ := strings.CutSuffix(shown(e["display_name"], name), " ("+person+")")
		out = append(out, map[string]any{"name": hosts[name] + "." + zone, "address": c["ip"], "device": called})
	}
	networks, err := o.deviceNetworks(ctx, device)
	if err != nil {
		return nil, err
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
			out = append(out, map[string]any{"name": name + "." + zone, "address": own[name], "device": ""})
		}
	}
	return out, nil
}
