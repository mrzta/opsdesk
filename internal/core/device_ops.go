package core

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/invites"
	"github.com/mrzta/opsdesk/internal/people"
)

// What the admin does with a device.

const (
	ownKey = "This device made its own key, which never leaves it. For another device or a fresh start, add a new device."

	ownDevice = "You are connected through this device now. Turned off here it loses the VPN, and it cannot turn itself " +
		"on again. To stop using the VPN, disconnect on the device itself."
)

var expiryPresets = map[string]int64{"1d": 86400, "7d": 7 * 86400, "30d": 30 * 86400}

type nameInput struct {
	Name string `json:"name"`
}

// RegisterDevices registers them.
func RegisterDevices(r *Registry) {
	action := "name:str, action:str, expires:int, warnings:list[str]"
	define(r, "clients.add", ModeWrite, "Create a new WireGuard VPN client profile with optional expiry and invite link.",
		"invalid_name invalid_profile invalid_expiry helper_failed",
		"name:str, profile:str, expires:int, invite_id:str, invite_token:str, invite_created:int, invite_expires:int", addClient)
	define(r, "clients.enable", ModeWrite, "Enable a disabled VPN client, updating expiry first if it expired.",
		"invalid_name expired invalid_expiry helper_failed", action, enableClient)
	define(r, "clients.disable", ModeWrite, "Disable a VPN client and revoke any active invite links; never the one that asks.",
		"invalid_name own_device helper_failed", action, disableClient)
	define(r, "clients.remove", ModeWrite, "Permanently remove a VPN client, its metadata, and its invite links.",
		"invalid_name confirmation_mismatch helper_failed", action, removeClient)
	define(r, "clients.rename", ModeWrite, "Set or clear a client's display name.",
		"invalid_name not_found helper_failed", "name:str, display_name:str", renameClient)
	define(r, "clients.set_lan_access", ModeWrite, "Let one client reach this server's LAN, or stop it.",
		"invalid_name not_split_client lan_access_disabled helper_failed",
		"name:str, lan_access:bool, clients_changed:tuple[str, ...], applied:bool", setLanAccess)
	define(r, "clients.set_expiry", ModeWrite, "Set or clear a client's automatic expiry timestamp.",
		"invalid_name invalid_expiry", "name:str, expires:int", setExpiry)
	define(r, "clients.get_config", ModeRead, "Read a client's WireGuard configuration text.",
		"invalid_name not_found own_key confirm_needed", "name:str, config:str", showConfig)
	define(r, "clients.sheet_live", ModeRead, "Read one client's sheet-refresh payload: cached base data plus live up/down rates.",
		"invalid_name not_found unavailable", "payload:dict[str, Any]", sheetLive)
}

func checkName(name string) error {
	if !validName(name) {
		return fail("invalid_name", "Invalid client name.", 404)
	}
	return nil
}

// known is the device of this name, or an error when there is none.
func known(ctx context.Context, op OpContext, name string) (map[string]any, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	c, err := op.findClient(ctx, name)
	if err == nil && c == nil {
		err = fail("not_found", "Client not found.", 404)
	}
	return c, err
}

// describe changes what is saved about a device, and logs it.
func (o OpContext) describe(ctx context.Context, name, action string, change func(e map[string]any), said ...field) error {
	if _, err := known(ctx, o, name); err != nil {
		return err
	}
	if err := o.Meta.Set(name, change); err != nil {
		return err
	}
	o.dropState("client:" + name)
	o.logFor(action, name, "", said...)
	return nil
}

// tell runs a command of the root helper about a device, and logs it as action.
func (o OpContext) tell(ctx context.Context, action, command, name string, said ...field) error {
	argv := []string{command, name}
	for _, x := range said {
		argv = append(argv, str(x.Value))
	}
	_, err := o.helperText(ctx, argv...)
	result := ""
	if err != nil {
		result = "error: " + err.Error()
	}
	o.logFor(action, name, result, said...)
	return err
}

func couldNot(what, name string, err error) error {
	return fail("helper_failed", fmt.Sprintf("Could not %s %s: %s", what, name, err), 502)
}

// asksFrom is whether this request comes through the VPN from that very device.
func asksFrom(op OpContext, c map[string]any) bool {
	return c != nil && op.CallerIP != "" && (op.CallerIP == c["ip"] || op.CallerIP == c["ip6"])
}

// parseExpiry is when a device ends; 0 is never.
func parseExpiry(choice, at string) (int64, error) {
	choice, at = strings.TrimSpace(choice), strings.TrimSpace(at)
	wrong := func(why string) (int64, error) { return 0, fail("invalid_expiry", why, 400) }
	switch {
	case choice == "" || choice == "never":
		return 0, nil
	case expiryPresets[choice] != 0:
		return time.Now().Unix() + expiryPresets[choice], nil
	case choice != "at":
		return wrong("Choose when this client expires.")
	case at == "":
		return wrong("Choose the date and time it should expire.")
	}
	for _, layout := range []string{"2006-01-02T15:04", "2006-01-02T15:04:05", "2006-01-02"} {
		for _, zone := range []string{"", "Z07:00"} {
			if when, err := time.ParseInLocation(layout+zone, strings.Replace(at, " ", "T", 1), time.Local); err == nil {
				return when.Unix(), nil
			}
		}
	}
	return wrong("That date and time could not be read.")
}

// setEnd sets when a device ends, and clears that it has ended.
func (o OpContext) setEnd(name string, at int64) error {
	if err := o.Meta.Set(name, func(e map[string]any) { e["expires_at"], e["expired_at"] = at, 0 }); err != nil {
		return err
	}
	said := field{Key: "expires", Value: at}
	if at == 0 {
		said.Value = "never"
	}
	o.logFor("expiry", name, "", said)
	return nil
}

func (o OpContext) expired(name string) bool {
	return expiryOf(o.Meta.Load()[name], o.now())["state"] == "expired"
}

type addInput struct {
	Name         string `json:"name"`
	Profile      string `json:"profile"`
	Expiry       string `json:"expiry" def:"never"`
	At           string `json:"at" def:""`
	CreateInvite bool   `json:"create_invite" def:"false"`
	Person       string `json:"person" def:""` // whose it is
	Reach        string `json:"reach" def:""`  // what it may reach: none, own or all; empty: as its person, else as the switches say
}

func addClient(ctx context.Context, op OpContext, in addInput) (any, error) {
	return addDevice(ctx, op, in, "", nil)
}

// addDevice is addClient; key is the public half of the key that the device made itself, or "": then the server makes both. note is what has to be known of
// the device from the start.
func addDevice(ctx context.Context, op OpContext, in addInput, key string, note map[string]any) (any, error) {
	name := strings.TrimSpace(in.Name)
	if !validName(name) {
		return nil, fail("invalid_name", "Invalid name: 1-15 chars, letters/digits/._- , must start with a letter or "+
			"digit, not all digits, not 'server'.", 400)
	}
	if in.Profile != "full" && in.Profile != "split" {
		return nil, fail("invalid_profile", "Choose a profile type.", 400)
	}
	expires, err := parseExpiry(in.Expiry, in.At)
	if err != nil {
		return nil, err
	}
	var whose people.Person
	if in.Person != "" {
		if whose, err = op.People.Find(in.Person); err != nil {
			return nil, personFailed(err)
		}
	}
	rule, err := op.chosen(ctx, reachInput{Mode: in.Reach})
	if err != nil {
		return nil, err
	}
	said := []field{{Key: "profile", Value: in.Profile}}
	if key != "" {
		said = append(said, field{Key: "pubkey", Value: key})
	}
	var unsaved error
	err = func() error {
		op.Meta.adding.Lock()
		defer op.Meta.adding.Unlock()
		if err := op.tell(ctx, "add", "add", name, said...); err != nil {
			return err
		}
		op.dropState("client:" + name)
		c, _ := op.findClient(ctx, name)
		unsaved = op.Meta.Added(name, in.Profile, str(c["pubkey"]), note)
		return nil
	}()
	if err != nil {
		return nil, couldNot("add", name, err)
	}
	if unsaved != nil && note != nil { // nobody could switch it off with the person
		_, _ = removeClient(context.WithoutCancel(ctx), op, removeInput{Name: name, Confirm: name})
		return nil, unsaved
	}
	if expires != 0 {
		if err := op.setEnd(name, expires); err != nil {
			return nil, err
		}
	}
	if whose.Name != "" || rule != nil {
		err := op.Meta.Set(name, func(e map[string]any) {
			if setRule(e, rule); whose.Name != "" {
				e["person"] = whose.Name
			}
		})
		if err == nil {
			err = op.tellNames(ctx, newNames{})
		}
		if err != nil { // it would reach more than it may
			_, _ = removeClient(ctx, op, removeInput{Name: name, Confirm: name})
			return nil, helperFailed(err)
		}
		if op.logRule(name, rule); whose.Name != "" {
			op.shareAgain(ctx, whose.Name)
		}
	} else {
		op.followNames(ctx)
	}
	out := map[string]any{
		"name": name, "profile": in.Profile, "expires": expires,
		"invite_id": "", "invite_token": "", "invite_created": 0, "invite_expires": 0,
	}
	if in.CreateInvite {
		link, token, err := newInvite(op, name, "", invites.DefaultTTL)
		if err != nil {
			return nil, err
		}
		out["invite_id"], out["invite_token"], out["invite_created"], out["invite_expires"] = link.ID, token, link.Created, link.Expires
	}
	return out, nil
}

func done(name, action string, expires int64, warnings ...string) map[string]any {
	return map[string]any{"name": name, "action": action, "expires": expires, "warnings": append([]string{}, warnings...)}
}

type enableInput struct {
	Name   string `json:"name"`
	Expiry string `json:"expiry" def:""`
	At     string `json:"at" def:""`
}

func enableClient(ctx context.Context, op OpContext, in enableInput) (any, error) {
	if err := checkName(in.Name); err != nil {
		return nil, err
	}
	var expires int64
	if op.expired(in.Name) {
		if strings.TrimSpace(in.Expiry) == "" {
			return nil, fail("expired", in.Name+" expired. Choose a new expiry or Never before enabling it.", 400)
		}
		var err error
		if expires, err = parseExpiry(in.Expiry, in.At); err != nil {
			return nil, err
		}
		if err := op.setEnd(in.Name, expires); err != nil {
			return nil, err
		}
	}
	if err := op.tell(ctx, "enable", "on", in.Name); err != nil {
		return nil, couldNot("enable", in.Name, err)
	}
	op.dropState("client:" + in.Name)
	return done(in.Name, "enable", expires), nil
}

func disableClient(ctx context.Context, op OpContext, in nameInput) (any, error) {
	if err := checkName(in.Name); err != nil {
		return nil, err
	}
	c, err := op.findClient(ctx, in.Name)
	if err != nil {
		op.logFor("disable", in.Name, "error: "+err.Error())
		return nil, couldNot("disable", in.Name, err)
	}
	if asksFrom(op, c) {
		op.logFor("disable", in.Name, "refused: the device that asks")
		return nil, fail("own_device", ownDevice, 409)
	}
	if err := op.tell(ctx, "disable", "off", in.Name); err != nil {
		return nil, couldNot("disable", in.Name, err)
	}
	op.dropState("client:" + in.Name)
	if _, err := op.Invites.RevokeClient(in.Name); err != nil {
		return nil, err
	}
	return done(in.Name, "disable", 0), nil
}

// endAccess ends the links, the code and the app tokens of a removed device; a warning when that could not be saved.
func (o OpContext) endAccess(name string) []string {
	_, err1 := o.Invites.RevokeClient(name)
	_, err2 := o.AppTokens.Revoke(func(t apptokens.Token) bool { return t.Device == name })
	if err := errors.Join(err1, err2, o.PCs.Forget(name)); err != nil {
		o.logFor("remove", name, "error: links or app tokens stayed: "+err.Error())
		return []string{"The invite link or connected app of " + name + " could not be turned off."}
	}
	return nil
}

type removeInput struct {
	Name    string `json:"name"`
	Confirm string `json:"confirm"`
}

func removeClient(ctx context.Context, op OpContext, in removeInput) (any, error) {
	if err := checkName(in.Name); err != nil {
		return nil, err
	}
	if in.Confirm != in.Name {
		return nil, fail("confirmation_mismatch", "Type the client name exactly to confirm removal.", 400)
	}
	err := func() error {
		op.Meta.adding.Lock()
		defer op.Meta.adding.Unlock()
		if err := op.tell(ctx, "remove", "remove", in.Name); err != nil {
			return err
		}
		op.Meta.Forget(in.Name)
		return nil
	}()
	if err != nil {
		return nil, couldNot("remove", in.Name, err)
	}
	op.dropState("client:" + in.Name)
	warnings := op.endAccess(in.Name)
	op.followNames(ctx)
	return done(in.Name, "remove", 0, warnings...), nil
}

type renameInput struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name" def:""`
}

func renameClient(ctx context.Context, op OpContext, in renameInput) (any, error) {
	display := cleanText(in.DisplayName)
	err := op.describe(ctx, in.Name, "rename", func(e map[string]any) {
		if delete(e, "display_name"); display != "" && display != in.Name {
			e["display_name"] = display
		}
	}, field{Key: "display_name", Value: shown(display, in.Name)})
	if err == nil {
		op.followNames(ctx)
	}
	return map[string]any{"name": in.Name, "display_name": display}, err
}

type lanInput struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

func setLanAccess(ctx context.Context, op OpContext, in lanInput) (any, error) {
	if err := checkName(in.Name); err != nil {
		return nil, err
	}
	st := op.netStatus(ctx)
	if problem := str(st["error"]); problem != "" {
		op.logFor("client_lan_access", in.Name, "error: "+problem)
		return nil, fail("helper_failed", "Could not read network settings: "+problem, 502)
	}
	split := rows(st["split_clients"])
	if byKey(split, "name")[in.Name] == nil {
		return nil, fail("not_split_client", in.Name+" sends everything through the VPN, so it can already reach the LAN.", 400)
	}
	if !truthy(st["lan_access"]) {
		return nil, fail("lan_access_disabled", "Turn on LAN access on the VPN page first.", 400)
	}
	var chosen []string
	for _, c := range split {
		if name := str(c["name"]); name != in.Name && truthy(c["has_lan"]) {
			chosen = append(chosen, name)
		}
	}
	if in.Enabled {
		chosen = append(chosen, in.Name)
	}
	res, err := op.netApply(ctx, true, truthy(st["client_to_client"]), str(st["lan_subnet"]), chosen, true)
	if err != nil {
		op.logFor("client_lan_access", in.Name, "error: "+err.Error())
		return nil, fail("helper_failed", "Could not set LAN access: "+err.Error(), 502)
	}
	op.dropState("client:"+in.Name, "net")
	actual := truthy(has(byKey(rows(res["split_clients"]), "name")[in.Name], "has_lan", in.Enabled))
	changed := texts(res["clients_changed"])
	op.logFor("client_lan_access", in.Name, "ok", field{Key: "lan", Value: onOff(actual)}, field{Key: "changed", Value: joined(changed)})
	return map[string]any{"name": in.Name, "lan_access": actual, "clients_changed": changed, "applied": false}, nil
}

type expiryInput struct {
	Name   string `json:"name"`
	Expiry string `json:"expiry" def:"never"`
	At     string `json:"at" def:""`
}

func setExpiry(_ context.Context, op OpContext, in expiryInput) (any, error) {
	if err := checkName(in.Name); err != nil {
		return nil, err
	}
	expires, err := parseExpiry(in.Expiry, in.At)
	if err == nil {
		err = op.setEnd(in.Name, expires)
	}
	if err != nil {
		return nil, err
	}
	op.dropState("client:" + in.Name)
	return map[string]any{"name": in.Name, "expires": expires}, nil
}

type configInput struct {
	Name  string `json:"name"`
	LogAs string `json:"log_as" def:""`
}

// showConfig is getConfig for a browser. The profile holds the device's key: a page that somebody left open does not give it away.
func showConfig(ctx context.Context, op OpContext, in configInput) (any, error) {
	said := in.LogAs
	in.LogAs = ""
	found, err := getConfig(ctx, op, in)
	if err == nil {
		err = op.needConfirmed()
	}
	if err != nil {
		return nil, err
	}
	if said != "" {
		op.logFor(said, in.Name, "")
	}
	return found, nil
}

// getConfig is the profile of a device, unless the device made its own key.
func getConfig(ctx context.Context, op OpContext, in configInput) (any, error) {
	if err := checkName(in.Name); err != nil {
		return nil, err
	}
	conf, err := op.helperText(ctx, "conf", in.Name)
	if err != nil {
		return nil, fail("not_found", shown(err.Error(), "Client not found."), 404)
	}
	if !strings.Contains(conf, "PrivateKey") {
		return nil, fail("own_key", ownKey, 409)
	}
	if in.LogAs != "" {
		op.logFor(in.LogAs, in.Name, "")
	}
	return map[string]any{"name": in.Name, "config": conf}, nil
}

func sheetLive(ctx context.Context, op OpContext, in nameInput) (any, error) {
	if err := checkName(in.Name); err != nil {
		return nil, err
	}
	base := op.Cache.Get(ctx, "client:"+in.Name, 5*time.Second, func(ctx context.Context) (map[string]any, error) { return sheet(ctx, op, in.Name) })
	if base == nil {
		return nil, fail("unavailable", "Client status unavailable", 502)
	}
	if len(base) == 0 {
		return nil, fail("not_found", "No such client.", 404)
	}
	snap, err := op.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	out := maps.Clone(base)
	delete(out, "_pubkey")
	rate := op.rates(rows(snap["peers"]))[str(base["_pubkey"])]
	out["up"], out["down"], out["up_h"], out["down_h"] = rate.RXBps, rate.TXBps, mbps(rate.RXBps), mbps(rate.TXBps)
	return map[string]any{"payload": out}, nil
}

// sheet is what a device's own page asks for every few seconds; empty when there is no such device.
func sheet(ctx context.Context, op OpContext, name string) (map[string]any, error) {
	c, err := op.findClient(ctx, name)
	if err != nil || c == nil {
		return map[string]any{}, err
	}
	st := op.netStatus(ctx)
	conf, err := op.helperText(ctx, "conf", name)
	readable := err == nil && strings.Contains(conf, "PrivateKey")
	list, err := clientRows(ctx, op, false, op.nowSecs())
	if err != nil {
		return nil, err
	}
	row, out := byKey(list, "name")[name], map[string]any{
		"state": "", "state_text": "", "dns_servers": texts(op.dnsBypass(ctx)["dns_servers"]), "lan_access": nil,
		"lan_global": truthy(st["lan_access"]), "profile_available": readable, "_pubkey": str(c["pubkey"]),
	}
	for k := range strings.FieldsSeq("name enabled online handshake handshake_ago handshake_abs endpoint ip ip6 tunnel type " +
		"type_guessed note owner dns_state dns_label dns_config") {
		out[k] = row[k]
	}
	rx, tx := asInt64(row["rx_bytes"]), asInt64(row["tx_bytes"])
	out["rx"], out["tx"], out["rx_h"], out["tx_h"] = rx, tx, humanBytes(rx), humanBytes(tx)
	if split := byKey(rows(st["split_clients"]), "name")[name]; split != nil {
		out["lan_access"] = truthy(split["has_lan"])
	}
	return out, nil
}
