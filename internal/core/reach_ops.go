package core

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	"github.com/mrzta/opsdesk/internal/dnsfilter"
	"github.com/mrzta/opsdesk/internal/people"
)

// What a device may reach here besides the internet and its exit node. Without a rule it goes by the switches, as it always did; the owner
// can choose one for a device, or for a person and all their devices. The server's firewall keeps to it (internal/root/reach.go), the names
// that a device hears follow it, and so do the networks that a PC shares.

const (
	reachNone = "none" // nothing else
	reachOwn  = "own"  // the other devices of the same person
	reachSome = "some" // those, and the chosen ones
	reachAll  = "all"  // every device, and the network that this server is in

	// Words of the root helper.
	wordAll, wordSwitch, wordHome = "*", "?", "@lan"
)

// RegisterReach registers choosing it, and whose a device is.
func RegisterReach(r *Registry) {
	refused := "not_found invalid_rule helper_failed"
	define(r, "clients.reach", ModeWrite, "Choose what one device may reach: none, own, some or all. Empty: as its person, else as the switches say.", refused, "name:str, mode:str", reachDevice)
	define(r, "people.reach", ModeWrite, "Choose the same for all devices of a person that have no rule of their own.", refused, "name:str, mode:str", reachPerson)
	define(r, "clients.belongs", ModeWrite, "Say whose device this is, or (no person) nobody's.", "not_found own_device helper_failed", "name:str, person:str", belongs)
}

// rules are all of them, read once.
type rules struct {
	clients []map[string]any
	known   map[string]map[string]any
	people  map[string]*people.Reach
	open    bool // the switch for all devices
}

func (o OpContext) rules(ctx context.Context, clients []map[string]any, known map[string]map[string]any) (*rules, error) {
	r := &rules{clients: clients, known: known, people: map[string]*people.Reach{}, open: truthy(o.netStatus(ctx)["client_to_client"])}
	all, err := o.People.List()
	for _, p := range all {
		r.people[p.Name] = p.Reach
	}
	return r, err
}

// ownRule is what was chosen for this device itself, or nil.
func ownRule(e map[string]any) *people.Reach {
	given, there := e["reach"].(map[string]any)
	if !there {
		return nil
	}
	return &people.Reach{Mode: str(given["mode"]), Devices: texts(given["devices"]), People: texts(given["people"]), LAN: truthy(given["lan"])}
}

// of is the rule that counts for a device, or nil.
func (r *rules) of(device string) *people.Reach {
	if own := ownRule(r.known[device]); own != nil {
		return own
	}
	return r.people[str(r.known[device]["person"])]
}

// mates are the other devices of the same person; a device that is nobody's has none.
func (r *rules) mates(device string) []string {
	return r.devicesOf(str(r.known[device]["person"]), device)
}

func (r *rules) devicesOf(person, but string) (out []string) {
	for _, c := range r.clients {
		if name := str(c["name"]); person != "" && name != but && str(r.known[name]["person"]) == person {
			out = append(out, name)
		}
	}
	return out
}

// words is what the root helper hears of a device, or nil: nothing special.
func (r *rules) words(device string) []string {
	rule, out := r.of(device), []string{}
	if rule == nil {
		if mates := r.mates(device); len(mates) > 0 {
			return append([]string{wordSwitch}, mates...)
		}
		return nil
	}
	switch rule.Mode {
	case reachAll:
		return []string{wordAll, wordHome}
	case reachSome:
		out = append(out, rule.Devices...)
		for _, person := range rule.People {
			out = append(out, r.devicesOf(person, device)...)
		}
		fallthrough
	case reachOwn:
		out = append(out, r.mates(device)...)
	}
	if rule.LAN {
		out = append(out, wordHome)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (r *rules) may(device, other string) bool {
	words := r.words(device)
	return slices.Contains(words, wordAll) || slices.Contains(words, other) || r.open && r.of(device) == nil
}

// mayBehind is whether it may reach the networks that another one shares, when they are for it at all.
func (r *rules) mayBehind(device, node string) bool {
	return r.of(device) == nil || r.may(device, node)
}

func (r *rules) mayHome(device string) bool {
	return r.of(device) == nil || slices.Contains(r.words(device), wordHome)
}

// networks are those behind the VPN that a device may reach: shared by others, and the one that this server is in.
func (r *rules) networks(device string, st, links map[string]any) (lans []string) {
	for _, n := range rows(links["nodes"]) {
		who, only := n["for"].([]any) // no list: everybody
		if node := str(n["name"]); node != device && (!only || slices.Contains(who, any(device))) && r.mayBehind(device, node) {
			lans = append(lans, texts(n["lans"])...)
		}
	}
	if truthy(st["lan_access"]) && truthy(st["lan_subnet"]) && r.mayHome(device) {
		lans = append(lans, str(st["lan_subnet"]))
	}
	slices.Sort(lans)
	return lans
}

// forgetGone takes devices and people out that are gone: a later one with that name is somebody else.
func (o OpContext) forgetGone(r *rules) error {
	device := func(name string) bool { return r.known[name] == nil }
	person := func(name string) bool { _, there := r.people[name]; return !there }
	old := func(rule *people.Reach) bool {
		return rule != nil && (slices.ContainsFunc(rule.Devices, device) || slices.ContainsFunc(rule.People, person))
	}
	clean := func(rule *people.Reach) *people.Reach {
		return &people.Reach{Mode: rule.Mode, Devices: slices.DeleteFunc(slices.Clone(rule.Devices), device), People: slices.DeleteFunc(slices.Clone(rule.People), person), LAN: rule.LAN}
	}
	for name, e := range r.known {
		if rule := ownRule(e); old(rule) {
			if err := o.Meta.Set(name, func(e map[string]any) { e["reach"] = asMap(clean(rule)) }); err != nil {
				return err
			}
			e["reach"] = asMap(clean(rule))
		}
	}
	for name, rule := range r.people {
		if old(rule) {
			if err := o.People.Change(name, func(p *people.Person) error { p.Reach = clean(rule); return nil }); err != nil {
				return err
			}
			r.people[name] = clean(rule)
		}
	}
	return nil
}

func asMap(rule *people.Reach) map[string]any {
	list := func(from []string) []any {
		out := []any{}
		for _, x := range from {
			out = append(out, x)
		}
		return out
	}
	return map[string]any{"mode": rule.Mode, "devices": list(rule.Devices), "people": list(rule.People), "lan": rule.LAN}
}

// row is what the page shows of the rule of a device.
func (r *rules) row(device string) map[string]any {
	rule, from := r.of(device), "device"
	if rule == nil {
		return map[string]any{"mode": "", "devices": []any{}, "people": []any{}, "lan": false, "from": ""}
	}
	if ownRule(r.known[device]) == nil {
		from = "person"
	}
	out := asMap(rule)
	out["from"] = from
	return out
}

type reachInput struct {
	Name    string   `json:"name"`
	Mode    string   `json:"mode"`
	Devices []string `json:"devices" def:""`
	People  []string `json:"people" def:""`
	LAN     bool     `json:"lan" def:"false"` // the network that this server is in too
}

// chosen is the rule that was chosen, or nil for none.
func (o OpContext) chosen(ctx context.Context, in reachInput) (*people.Reach, error) {
	if in.Mode == "" {
		return nil, nil
	}
	if !slices.Contains([]string{reachNone, reachOwn, reachSome, reachAll}, in.Mode) {
		return nil, fail("invalid_rule", "Choose none, own, some or all.", 400)
	}
	rule := &people.Reach{Mode: in.Mode, LAN: in.LAN && in.Mode != reachAll}
	if in.Mode != reachSome {
		return rule, nil
	}
	for _, name := range in.Devices {
		if _, err := known(ctx, o, name); err != nil {
			return nil, err
		}
	}
	for i, name := range in.People {
		if _, err := o.People.Find(name); err != nil {
			return nil, personFailed(err)
		}
		in.People[i] = people.Name(name)
	}
	if rule.Devices, rule.People = in.Devices, in.People; len(in.Devices)+len(in.People) == 0 {
		return nil, fail("invalid_rule", "Choose at least one device or person.", 400)
	}
	return rule, nil
}

func (o OpContext) logRule(name string, rule *people.Reach) {
	if rule == nil {
		o.logFor("reach", name, "ok", field{Key: "rule", Value: "none of its own"})
		return
	}
	o.logFor("reach", name, "ok", field{Key: "rule", Value: rule.Mode}, field{Key: "to", Value: shown(strings.Join(append(slices.Clone(rule.Devices), rule.People...), ","), "-")},
		field{Key: "home", Value: onOff(rule.LAN || rule.Mode == reachAll)})
}

// follow makes the firewall keep to a change. When it can not, the change is taken back: the page must never show a rule that is not there.
func (o OpContext) follow(ctx context.Context, back func()) error {
	err := o.tellNames(ctx, newNames{})
	if err != nil {
		back()
		o.followNames(ctx)
		return fail("helper_failed", "The server could not keep to this rule, so it is as before: "+err.Error(), 502)
	}
	return nil
}

func reachDevice(ctx context.Context, op OpContext, in reachInput) (any, error) {
	if _, err := known(ctx, op, in.Name); err != nil {
		return nil, err
	}
	rule, err := op.chosen(ctx, in)
	if err != nil {
		return nil, err
	}
	was, had := op.Meta.Load()[in.Name]["reach"]
	if err := op.Meta.Set(in.Name, func(e map[string]any) { setRule(e, rule) }); err != nil {
		return nil, err
	}
	err = op.follow(ctx, func() {
		_ = op.Meta.Set(in.Name, func(e map[string]any) {
			if delete(e, "reach"); had {
				e["reach"] = was
			}
		})
	})
	if err != nil {
		return nil, err
	}
	op.dropState("client:"+in.Name, "net")
	op.logRule(in.Name, rule)
	return map[string]any{"name": in.Name, "mode": in.Mode}, nil
}

func setRule(e map[string]any, rule *people.Reach) {
	if delete(e, "reach"); rule != nil {
		e["reach"] = asMap(rule)
	}
}

func reachPerson(ctx context.Context, op OpContext, in reachInput) (any, error) {
	p, err := op.People.Find(in.Name)
	if err != nil {
		return nil, personFailed(err)
	}
	rule, err := op.chosen(ctx, in)
	if err != nil {
		return nil, err
	}
	set := func(rule *people.Reach) error {
		return op.People.Change(p.Name, func(p *people.Person) error { p.Reach = rule; return nil })
	}
	if err := set(rule); err != nil {
		return nil, personFailed(err)
	}
	if err := op.follow(ctx, func() { _ = set(p.Reach) }); err != nil {
		return nil, err
	}
	op.dropState("net")
	op.logRule(p.Name, rule)
	return map[string]any{"name": p.Name, "mode": in.Mode}, nil
}

type belongsInput struct {
	Name   string `json:"name"`
	Person string `json:"person"`
}

// belongs is for devices that the admin made. One that an app made with somebody's name and password stays theirs.
func belongs(ctx context.Context, op OpContext, in belongsInput) (any, error) {
	if _, err := known(ctx, op, in.Name); err != nil {
		return nil, err
	}
	was, now := op.Meta.Load()[in.Name], ""
	if in.Person != "" {
		p, err := op.People.Find(in.Person)
		if err != nil {
			return nil, personFailed(err)
		}
		if p.Off {
			return nil, fail("not_found", p.Name+" is switched off. Switch them on first.", 409)
		}
		now = p.Name
	}
	before := str(was["person"])
	if str(was["machine"]) != "" && before != now {
		return nil, fail("own_device", before+" signed in with the app on this device, so it stays theirs. Remove it there to use it for somebody else.", 409)
	}
	set := func(person string) error {
		return op.Meta.Set(in.Name, func(e map[string]any) {
			if delete(e, "person"); person != "" {
				e["person"] = person
			}
		})
	}
	if err := set(now); err != nil {
		return nil, err
	}
	if err := op.follow(ctx, func() { _ = set(before) }); err != nil {
		return nil, err
	}
	for _, person := range slices.Compact([]string{before, now}) { // networks that are only shared with devices of the same person
		op.shareAgain(ctx, person)
	}
	op.dropState("client:"+in.Name, "net")
	op.logFor("belongs", in.Name, "ok", field{Key: "person", Value: shown(now, "nobody")})
	return map[string]any{"name": in.Name, "person": now}, nil
}

// hideNames says to the name filter which names a device with a rule may know (internal/dnsfilter).
func (o OpContext) hideNames(ctx context.Context, r *rules, names, own map[string]string, ending string) {
	out := &dnsfilter.Rules{Ending: ending, Names: map[string]netip.Addr{}, May: map[netip.Addr]func(netip.Addr) bool{}}
	for _, from := range []map[string]string{names, own} { // what a person wrote comes first
		for name, text := range from {
			if ip, err := netip.ParseAddr(text); err == nil {
				out.Names[name] = ip
			}
		}
	}
	whose := map[netip.Addr]string{}
	for _, c := range r.clients {
		if ip, err := netip.ParseAddr(str(c["ip"])); err == nil {
			whose[ip] = str(c["name"])
		}
	}
	var st, links map[string]any
	for ip, device := range whose {
		if r.of(device) == nil || slices.Contains(r.words(device), wordAll) {
			continue
		}
		if len(own) > 0 && links == nil {
			st = o.netStatus(ctx)
			links, _ = o.linksStatus(ctx) // when it can not be read, their names stay hidden
		}
		networks := []netip.Prefix{}
		for _, text := range r.networks(device, st, links) {
			if n, err := netip.ParsePrefix(text); err == nil {
				networks = append(networks, n)
			}
		}
		out.May[ip] = func(to netip.Addr) bool {
			if other, there := whose[to]; there {
				return other == device || r.may(device, other)
			}
			return slices.ContainsFunc(networks, func(n netip.Prefix) bool { return n.Contains(to) })
		}
	}
	o.Hidden.Set(out)
}
