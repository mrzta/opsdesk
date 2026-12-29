package core

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"log"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// A PC shares the network it is on, so that other devices reach what is there: a printer, a disk. The PC asks, and the
// admin says who may: only the devices of the same person, or everybody. Until then nothing changes here, and another
// network is a new question. The traffic runs in a link of its own inside the VPN (internal/root/network_links.go).

// RegisterShares registers the admin's answer.
func RegisterShares(r *Registry) {
	define(r, "clients.share_lan", ModeWrite, "Let other devices reach the network that this device offers to share, or stop it.",
		"not_found nothing_offered changed is_exit same_network helper_failed", "name:str, net:str, on:bool, all:bool", shareLAN)
}

// offer is what is kept of it with the device. State: asked, on, or refused.
type offer struct {
	Net   string `json:"net"`
	Key   string `json:"key"` // the PC's public key for the link
	State string `json:"state"`
	All   bool   `json:"all,omitempty"`
	At    int64  `json:"at"`
}

func offerOf(e map[string]any) (o offer, there bool) {
	text, err := json.Marshal(e["share"])
	return o, err == nil && json.Unmarshal(text, &o) == nil && o.Net != ""
}

// row is what the console shows of it.
func (f offer) row() map[string]any {
	return map[string]any{"net": f.Net, "state": f.State, "all": f.All}
}

func (o OpContext) keepOffer(device string, f *offer) error {
	return o.Meta.Set(device, func(e map[string]any) {
		if delete(e, "share"); f != nil {
			e["share"] = f
		}
	})
}

// OfferLAN is the PC's side: this network, with this key; without one it shares nothing any more.
func OfferLAN(ctx context.Context, op OpContext, network, key string) (map[string]any, error) {
	device := op.AppToken.Device
	if err := op.ownDevice(ctx, device); err != nil {
		return nil, err
	}
	was, there := offerOf(op.Meta.Load()[device])
	if network == "" {
		if there && was.State == "on" {
			if err := op.link(ctx, device, offer{}); err != nil {
				return nil, err
			}
		}
		if there {
			op.logFor("share_lan", device, "ended", field{Key: "net", Value: was.Net})
		}
		if err := op.keepOffer(device, nil); err != nil {
			return nil, err
		}
		return op.sharing(ctx, device), nil
	}
	n, err := netip.ParsePrefix(network)
	if err != nil || n != n.Masked() || !n.Addr().Is4() || !n.Addr().IsPrivate() || n.Bits() < 16 || n.Bits() > 30 {
		return nil, fail("invalid_input", "Only an ordinary home or office network can be shared, like 192.168.1.0/24.", 400)
	}
	if raw, err := base64.StdEncoding.DecodeString(key); err != nil || len(raw) != 32 {
		return nil, fail("invalid_input", "The key is not valid.", 400)
	}
	if vpn, err := netip.ParsePrefix(str(op.netStatus(ctx)["wg_subnet"])); err != nil || vpn.Overlaps(n) {
		return nil, fail("same_network", "Your network uses the same addresses as the VPN itself, so it can't be shared.", 409)
	}
	if there && was.Net == network && was.Key == key {
		return op.sharing(ctx, device), nil
	}
	if there && was.State == "on" { // another one, or the app was installed again and this may be another place: that is a new question
		if err := op.link(ctx, device, offer{}); err != nil {
			return nil, err
		}
	}
	now := offer{Net: network, Key: key, State: "asked", At: time.Now().Unix()}
	if err := op.keepOffer(device, &now); err != nil {
		return nil, err
	}
	op.logFor("share_lan", device, now.State, field{Key: "net", Value: network})
	return op.sharing(ctx, device), nil
}

type shareInput struct {
	Name string `json:"name"`
	Net  string `json:"net"` // the one that the admin was shown
	On   bool   `json:"on"`
	All  bool   `json:"all" def:"false"` // everybody on the VPN, and not only the same person's devices
}

func shareLAN(ctx context.Context, op OpContext, in shareInput) (any, error) {
	client, err := op.findClient(ctx, in.Name)
	if err != nil {
		return nil, helperFailed(err)
	}
	if client == nil {
		return nil, fail("not_found", "Client not found.", 404)
	}
	f, there := offerOf(op.Meta.Load()[in.Name])
	if !there {
		return nil, fail("nothing_offered", in.Name+" does not offer a network now. Switch it on in the app on that PC first.", 409)
	}
	was := f.State
	f.State, f.All = map[bool]string{true: "on", false: "refused"}[in.On], in.On && in.All
	if in.On {
		if err := op.canShare(ctx, in, f); err != nil {
			return nil, err
		}
	}
	if in.On || was == "on" {
		if err := op.link(ctx, in.Name, f); err != nil {
			return nil, err
		}
	}
	if err := op.keepOffer(in.Name, &f); err != nil {
		return nil, err
	}
	op.logFor("share_lan", in.Name, f.State, field{Key: "net", Value: f.Net}, field{Key: "for", Value: map[bool]string{true: "everybody", false: "own devices"}[f.All]})
	return map[string]any{"name": in.Name, "on": in.On, "all": f.All}, nil
}

// canShare says why this network can't be shared now, or nil.
func (o OpContext) canShare(ctx context.Context, in shareInput, f offer) error {
	if in.Net != f.Net {
		return fail("changed", in.Name+" is on another network now, "+f.Net+". Look at it again before you allow it.", 409)
	}
	links, err := o.linksStatus(ctx)
	if err != nil {
		return helperFailed(err)
	}
	mine, err := netip.ParsePrefix(f.Net)
	if err != nil {
		return helperFailed(err)
	}
	for _, n := range rows(links["nodes"]) {
		if n["name"] == in.Name {
			if truthy(n["exit"]) {
				return fail("is_exit", in.Name+" is an exit node for other devices, so it can't share its network too.", 409)
			}
			continue
		}
		for _, lan := range texts(n["lans"]) {
			if other, err := netip.ParsePrefix(lan); err == nil && other.Overlaps(mine) {
				return fail("same_network", str(n["name"])+" already shares a network with the same addresses, "+lan+", and devices can't tell the two apart. "+
					"Stop that one first, or change the addresses in one of the two routers.", 409)
			}
		}
	}
	return nil
}

// link makes the link of a device that shares, or takes it away.
func (o OpContext) link(ctx context.Context, device string, f offer) error {
	given := map[string]any{"pub": f.Key, "exit": false, "lans": []string{}}
	if f.State == "on" {
		given["lans"] = []string{f.Net}
		if !f.All {
			mates, err := o.mates(ctx, device)
			if err != nil {
				return err
			}
			given["for"] = mates
		}
	}
	text, err := json.Marshal(given)
	if err != nil {
		return err
	}
	_, err = o.helperJSON(ctx, "link-set", device, string(text))
	o.dropState("client:"+device, "net")
	if err != nil {
		o.logFor("share_lan", device, "error: "+err.Error())
		return fail("helper_failed", "The network could not be shared: "+err.Error(), 502)
	}
	return nil
}

// mates are the other devices of the same person. Devices that are nobody's belong together too: the admin made them.
func (o OpContext) mates(ctx context.Context, device string) ([]string, error) {
	person := str(o.Meta.Load()[device]["person"])
	theirs, err := o.devicesOf(ctx, person)
	if err != nil {
		return nil, err
	}
	names := slices.Sorted(maps.Keys(theirs))
	return append([]string{}, slices.DeleteFunc(names, func(name string) bool { return name == device })...), nil
}

// shareAgain gives a new device of somebody what the others may reach already.
func (o OpContext) shareAgain(ctx context.Context, person string) {
	for device, e := range o.Meta.Load() {
		if f, there := offerOf(e); there && f.State == "on" && !f.All && str(e["person"]) == person {
			if err := o.link(ctx, device, f); err != nil {
				log.Printf("the network of %s is not shared with the new device: %v", device, err)
			}
		}
	}
}

// sharing is what the PC is told: the answer, and once it is yes, its side of the link.
func (o OpContext) sharing(ctx context.Context, device string) map[string]any {
	f, there := offerOf(o.Meta.Load()[device])
	out := map[string]any{"state": cmp.Or(f.State, "off"), "net": f.Net, "key": f.Key}
	if !there || f.State != "on" {
		return out
	}
	links, err := o.linksStatus(ctx)
	if err != nil {
		return out
	}
	for _, n := range rows(links["nodes"]) {
		if n["name"] == device {
			out["public_key"], out["endpoint"], out["address"] = n["public_key"], n["endpoint"], n["address"]
		}
	}
	return out
}
