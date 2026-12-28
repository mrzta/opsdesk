package core

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/actionlog"
	"github.com/mrzta/opsdesk/internal/clientmeta"
	"github.com/mrzta/opsdesk/internal/dnsbypass"
	"github.com/mrzta/opsdesk/internal/formatting"
	"github.com/mrzta/opsdesk/internal/history"
	"github.com/mrzta/opsdesk/internal/invites"
)

const (
	ownKey = "This PC made its own key, which never leaves it. For another device or a fresh start, add a new device."

	ownDevice = "You are connected through this device now. Turned off here it loses the VPN, and it cannot turn itself " +
		"on again. To stop using the VPN, disconnect on the device itself."

	gib       = 1 << 30
	maxCap    = 1024 * gib
	badCap    = "Enter the monthly cap as a number of GiB."
	clientTTL = 5 * time.Second
)

var expiryPresets = map[string]int64{"1d": 86400, "7d": 7 * 86400, "30d": 30 * 86400}

type field = actionlog.Field

type nameInput struct {
	Name string `json:"name"`
}

// RegisterDevices registers what the admin does with a device.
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
	define(r, "clients.set_type", ModeWrite, "Set a client's device type metadata.",
		"invalid_name invalid_type not_found helper_failed", "name:str, device_type:str, label:str, type_guessed:bool", setType)
	define(r, "clients.set_place", ModeWrite, "Name or clear the friendly label for a public connection endpoint host.",
		"invalid_host", "host:str, place:str", setPlace)
	define(r, "clients.rename", ModeWrite, "Set or clear a client's display name.",
		"invalid_name not_found helper_failed", "name:str, display_name:str", renameClient)
	define(r, "clients.set_details", ModeWrite, "Save a client's note and owner metadata.",
		"invalid_name not_found helper_failed", "name:str, note:str, owner:str", setDetails)
	define(r, "clients.set_tunnel", ModeWrite, "Record a client's tunnel type label (full or split).",
		"invalid_name invalid_tunnel not_found helper_failed", "name:str, tunnel:str", setTunnel)
	define(r, "clients.set_lan_access", ModeWrite, "Let one client reach this server's LAN, or stop it.",
		"invalid_name not_split_client lan_access_disabled helper_failed",
		"name:str, lan_access:bool, clients_changed:tuple[str, ...], applied:bool", setLanAccess)
	define(r, "clients.set_expiry", ModeWrite, "Set or clear a client's automatic expiry timestamp.",
		"invalid_name invalid_expiry", "name:str, expires:int", setExpiry)
	define(r, "clients.set_usage_cap", ModeWrite, "Set or clear a client's optional monthly data usage cap.",
		"invalid_name not_found invalid_cap helper_failed", "name:str, cap_bytes:int, cap_gib:str, cap_h:str", setUsageCap)
	define(r, "clients.bulk", ModeWrite, "Run a bulk action (enable, disable, expiry, rewrite-dns, remove) across selected clients.",
		"invalid_action empty_selection invalid_expiry confirmation_mismatch",
		"action:str, results:list[dict[str, Any]], revoke_reveal:bool", bulkClients)
	define(r, "clients.get_config", ModeRead, "Read a client's WireGuard configuration text.",
		"invalid_name not_found own_key", "name:str, config:str", GetConfig)
	define(r, "clients.export_csv", ModeRead, "Export all or selected VPN clients to CSV text.",
		"helper_failed", "csv_text:str, count:int", exportCSV)
	define(r, "clients.sheet_live", ModeRead, "Read one client's sheet-refresh payload: cached base data plus live up/down rates.",
		"invalid_name not_found unavailable", "payload:dict[str, Any]", sheetLive)
}

func checkName(name string) error {
	if !ValidClientName(name) {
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
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, fail("not_found", "Client not found.", 404)
	}
	return c, nil
}

// asksFrom is whether this request comes through the VPN from that very device.
func asksFrom(op OpContext, c map[string]any) bool {
	return op.CallerIP != "" && op.CallerIP != "-" && c != nil && (op.CallerIP == str(c["ip"]) || op.CallerIP == str(c["ip6"]))
}

func orNever(at int64) any {
	if at == 0 {
		return "never"
	}
	return at
}

// parseExpiry is when a device ends; 0 is never.
func parseExpiry(op OpContext, choice, at string) (int64, error) {
	choice = strings.TrimSpace(choice)
	if choice == "" || choice == "never" {
		return 0, nil
	}
	if secs := expiryPresets[choice]; secs != 0 {
		return op.now() + secs, nil
	}
	if choice != "at" {
		return 0, fail("invalid_expiry", "Choose when this client expires.", 400)
	}
	at = strings.TrimSpace(at)
	if at == "" {
		return 0, fail("invalid_expiry", "Choose the date and time it should expire.", 400)
	}
	for _, layout := range []string{"2006-01-02T15:04", "2006-01-02T15:04:05", "2006-01-02"} {
		for _, zone := range []string{"", "Z07:00"} {
			if when, err := time.ParseInLocation(layout+zone, strings.Replace(at, " ", "T", 1), time.Local); err == nil {
				return when.Unix(), nil
			}
		}
	}
	return 0, fail("invalid_expiry", "That date and time could not be read.", 400)
}

func expired(op OpContext, name string) bool {
	entry := op.Meta.Load()[name]
	return clientmeta.ExpiryStatus(asInt64(entry["expires_at"]), asInt64(entry["expired_at"]), op.now())["state"] == "expired"
}

type expiryInput struct {
	Name   string `json:"name"`
	Expiry string `json:"expiry" def:"never"`
	At     string `json:"at" def:""`
}

type addInput struct {
	Name         string `json:"name"`
	Profile      string `json:"profile"`
	Expiry       string `json:"expiry" def:"never"`
	At           string `json:"at" def:""`
	CreateInvite bool   `json:"create_invite" def:"false"`
}

func addClient(ctx context.Context, op OpContext, in addInput) (any, error) {
	name := strings.TrimSpace(in.Name)
	if !ValidClientName(name) {
		return nil, fail("invalid_name", "Invalid name: 1-15 chars, letters/digits/._- , must start with a letter or "+
			"digit, not all digits, not 'server'.", 400)
	}
	if in.Profile != "full" && in.Profile != "split" {
		return nil, fail("invalid_profile", "Choose a profile type.", 400)
	}
	expires, err := parseExpiry(op, in.Expiry, in.At)
	if err != nil {
		return nil, err
	}
	profile := field{Key: "profile", Value: in.Profile}
	if _, err := op.helperText(ctx, "add", name, in.Profile); err != nil {
		op.logFor("add", name, "error: "+err.Error(), profile)
		return nil, fail("helper_failed", fmt.Sprintf("Could not add %s: %s", name, err), 502)
	}
	op.logFor("add", name, "", profile)
	op.dropState("client:" + name)
	c, _ := op.findClient(ctx, name)
	op.Meta.SetTunnel(name, in.Profile, "added", str(c["pubkey"]))
	if expires != 0 {
		if err := op.Meta.SetExpiry(name, expires); err != nil {
			return nil, err
		}
		op.logFor("expiry", name, "", field{Key: "expires", Value: expires})
	}
	out := map[string]any{
		"name": name, "profile": in.Profile, "expires": expires,
		"invite_id": "", "invite_token": "", "invite_created": 0, "invite_expires": 0,
	}
	if in.CreateInvite {
		rec, token, err := newInvite(op, name, invites.DefaultTTL)
		if err != nil {
			return nil, err
		}
		out["invite_id"], out["invite_token"], out["invite_created"], out["invite_expires"] = rec.ID, token, rec.Created, rec.Expires
	}
	op.zoneReconcile(ctx)
	return out, nil
}

func done(name, action string, expires int64, warnings []string) map[string]any {
	if warnings == nil {
		warnings = []string{}
	}
	return map[string]any{"name": name, "action": action, "expires": expires, "warnings": warnings}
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
	if expired(op, in.Name) {
		if strings.TrimSpace(in.Expiry) == "" {
			return nil, fail("expired", in.Name+" expired. Choose a new expiry or Never before enabling it.", 400)
		}
		var err error
		if expires, err = parseExpiry(op, in.Expiry, in.At); err != nil {
			return nil, err
		}
		if err := op.Meta.SetExpiry(in.Name, expires); err != nil {
			return nil, err
		}
		op.logFor("expiry", in.Name, "", field{Key: "expires", Value: orNever(expires)})
	}
	if _, err := op.helperText(ctx, "on", in.Name); err != nil {
		op.logFor("enable", in.Name, "error: "+err.Error())
		return nil, fail("helper_failed", fmt.Sprintf("Could not enable %s: %s", in.Name, err), 502)
	}
	op.logFor("enable", in.Name, "")
	op.dropState("client:" + in.Name)
	return done(in.Name, "enable", expires, nil), nil
}

func disableClient(ctx context.Context, op OpContext, in nameInput) (any, error) {
	if err := checkName(in.Name); err != nil {
		return nil, err
	}
	c, err := op.findClient(ctx, in.Name)
	if err == nil && asksFrom(op, c) {
		op.logFor("disable", in.Name, "refused: the device that asks")
		return nil, fail("own_device", ownDevice, 409)
	}
	if err == nil {
		_, err = op.helperText(ctx, "off", in.Name)
	}
	if err != nil {
		op.logFor("disable", in.Name, "error: "+err.Error())
		return nil, fail("helper_failed", fmt.Sprintf("Could not disable %s: %s", in.Name, err), 502)
	}
	op.logFor("disable", in.Name, "")
	op.dropState("client:" + in.Name)
	if err := op.Invites.RevokeClient(in.Name); err != nil {
		return nil, err
	}
	return done(in.Name, "disable", 0, nil), nil
}

// endAccess ends the links and app tokens of a removed device; a warning when that could not be saved.
func endAccess(op OpContext, name string) []string {
	err := op.Invites.RevokeClient(name)
	if err == nil {
		err = op.AppTokens.RevokeDevice(name, "", "")
	}
	if err != nil {
		op.logFor("remove", name, "error: links or app tokens stayed: "+err.Error())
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
	if _, err := op.helperText(ctx, "remove", in.Name); err != nil {
		op.logFor("remove", in.Name, "error: "+err.Error())
		return nil, fail("helper_failed", fmt.Sprintf("Could not remove %s: %s", in.Name, err), 502)
	}
	op.logFor("remove", in.Name, "")
	op.dropState("client:" + in.Name)
	warnings := endAccess(op, in.Name)
	op.Meta.Forget(in.Name)
	op.zoneReconcile(ctx)
	return done(in.Name, "remove", 0, warnings), nil
}

type typeInput struct {
	Name       string `json:"name"`
	DeviceType string `json:"device_type"`
}

func setType(ctx context.Context, op OpContext, in typeInput) (any, error) {
	if err := checkName(in.Name); err != nil {
		return nil, err
	}
	kind := strings.TrimSpace(in.DeviceType)
	if !validDeviceTypes[kind] {
		return nil, fail("invalid_type", "Choose a device type.", 400)
	}
	if _, err := known(ctx, op, in.Name); err != nil {
		return nil, err
	}
	if err := op.Meta.SetType(in.Name, kind); err != nil {
		return nil, err
	}
	op.dropState("client:" + in.Name)
	op.logFor("client_type", in.Name, "", field{Key: "type", Value: kind})
	return map[string]any{"name": in.Name, "device_type": kind, "label": clientmeta.TypeLabels[kind], "type_guessed": false}, nil
}

type placeInput struct {
	Host  string `json:"host"`
	Place string `json:"place" def:""`
}

func setPlace(_ context.Context, op OpContext, in placeInput) (any, error) {
	host, place := strings.TrimSpace(in.Host), clientmeta.Cut(clientmeta.CleanText(in.Place), 40)
	if host == "" || len([]rune(host)) > 64 || strings.ContainsAny(host, `/\`) || len(strings.Fields(host)) != 1 {
		return nil, fail("invalid_host", "That is not a valid connection address.", 400)
	}
	if err := op.Meta.SetPlace(host, place); err != nil {
		return nil, err
	}
	shown := place
	if shown == "" {
		shown = "-"
	}
	op.logFor("place", host, "", field{Key: "place", Value: shown})
	return map[string]any{"host": host, "place": place}, nil
}

type renameInput struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name" def:""`
}

func renameClient(ctx context.Context, op OpContext, in renameInput) (any, error) {
	if _, err := known(ctx, op, in.Name); err != nil {
		return nil, err
	}
	display := clientmeta.CleanText(in.DisplayName)
	if err := op.Meta.SetDisplayName(in.Name, display); err != nil {
		return nil, err
	}
	op.dropState("client:" + in.Name)
	shown := display
	if shown == "" {
		shown = in.Name
	}
	op.logFor("rename", in.Name, "", field{Key: "display_name", Value: shown})
	return map[string]any{"name": in.Name, "display_name": display}, nil
}

type detailsInput struct {
	Name  string `json:"name"`
	Note  string `json:"note" def:""`
	Owner string `json:"owner" def:""`
}

func setDetails(ctx context.Context, op OpContext, in detailsInput) (any, error) {
	if _, err := known(ctx, op, in.Name); err != nil {
		return nil, err
	}
	note, owner := clientmeta.CleanText(in.Note), clientmeta.CleanText(in.Owner)
	if err := op.Meta.SetDetails(in.Name, note, owner); err != nil {
		return nil, err
	}
	op.dropState("client:" + in.Name)
	yes := func(s string) string {
		if s != "" {
			return "yes"
		}
		return "no"
	}
	op.logFor("client_details", in.Name, "", field{Key: "note", Value: yes(note)}, field{Key: "owner", Value: yes(owner)})
	return map[string]any{"name": in.Name, "note": note, "owner": owner}, nil
}

type tunnelInput struct {
	Name   string `json:"name"`
	Tunnel string `json:"tunnel"`
}

func setTunnel(ctx context.Context, op OpContext, in tunnelInput) (any, error) {
	if err := checkName(in.Name); err != nil {
		return nil, err
	}
	if in.Tunnel != "full" && in.Tunnel != "split" {
		return nil, fail("invalid_tunnel", "Choose full or split.", 400)
	}
	c, err := known(ctx, op, in.Name)
	if err != nil {
		return nil, err
	}
	op.Meta.SetTunnel(in.Name, in.Tunnel, "set", str(c["pubkey"]))
	op.dropState("client:" + in.Name)
	op.logFor("tunnel", in.Name, "", field{Key: "tunnel", Value: in.Tunnel})
	return map[string]any{"name": in.Name, "tunnel": in.Tunnel}, nil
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
	var chosen []string
	split := false
	for _, c := range rows(st["split_clients"]) {
		name := str(c["name"])
		split = split || name == in.Name
		if name != in.Name && truthy(c["has_lan"]) || name == in.Name && in.Enabled && truthy(c["has_lan"]) {
			chosen = append(chosen, name)
		}
	}
	if !split {
		return nil, fail("not_split_client", in.Name+" sends everything through the VPN, so it can already reach the LAN.", 400)
	}
	if !truthy(st["lan_access"]) {
		return nil, fail("lan_access_disabled", "Turn on LAN access on the VPN page first.", 400)
	}
	if in.Enabled && !slices.Contains(chosen, in.Name) {
		chosen = append(chosen, in.Name)
	}
	res, err := op.netApply(ctx, true, truthy(st["client_to_client"]), str(st["lan_subnet"]), chosen, true)
	if err != nil {
		op.logFor("client_lan_access", in.Name, "error: "+err.Error())
		return nil, fail("helper_failed", "Could not set LAN access: "+err.Error(), 502)
	}
	op.dropState("client:"+in.Name, "net")
	actual := in.Enabled
	for _, c := range rows(res["split_clients"]) {
		if has, ok := c["has_lan"]; ok && str(c["name"]) == in.Name {
			actual = truthy(has)
			break
		}
	}
	changed := texts(res["clients_changed"])
	shown := strings.Join(changed, ",")
	if shown == "" {
		shown = "-"
	}
	op.logFor("client_lan_access", in.Name, "ok", field{Key: "lan", Value: onOff(actual)}, field{Key: "changed", Value: shown})
	return map[string]any{"name": in.Name, "lan_access": actual, "clients_changed": changed, "applied": false}, nil
}

func setExpiry(_ context.Context, op OpContext, in expiryInput) (any, error) {
	if err := checkName(in.Name); err != nil {
		return nil, err
	}
	expires, err := parseExpiry(op, in.Expiry, in.At)
	if err != nil {
		return nil, err
	}
	if err := op.Meta.SetExpiry(in.Name, expires); err != nil {
		return nil, err
	}
	op.dropState("client:" + in.Name)
	op.logFor("expiry", in.Name, "", field{Key: "expires", Value: orNever(expires)})
	return map[string]any{"name": in.Name, "expires": expires}, nil
}

// parseCap is a number of GiB in bytes; nothing or 0 is no cap.
func parseCap(text string) (int64, string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, ""
	}
	v, err := strconv.ParseFloat(text, 64)
	switch size := math.RoundToEven(v * gib); {
	case err != nil || math.IsNaN(v) || math.IsInf(v, 0) || strings.ContainsAny(text, "xX"):
		return 0, badCap
	case v < 0:
		return 0, "The monthly cap cannot be negative."
	case v == 0:
		return 0, ""
	case size <= 0:
		return 0, "The monthly cap is too small."
	case size > maxCap:
		return 0, "The monthly cap is too large."
	default:
		return int64(size), ""
	}
}

type capInput struct {
	Name   string `json:"name"`
	CapGiB string `json:"cap_gib" def:""`
}

func setUsageCap(ctx context.Context, op OpContext, in capInput) (any, error) {
	if _, err := known(ctx, op, in.Name); err != nil {
		return nil, err
	}
	size, problem := parseCap(in.CapGiB)
	if problem != "" {
		return nil, fail("invalid_cap", problem, 400)
	}
	if err := op.Meta.SetUsageCap(in.Name, size); err != nil {
		return nil, err
	}
	op.dropState("client:" + in.Name)
	out := map[string]any{"name": in.Name, "cap_bytes": size, "cap_gib": "", "cap_h": ""}
	var shown any = "none"
	if size != 0 {
		shown = size
		out["cap_gib"] = strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.3f", float64(size)/gib), "0"), ".")
		out["cap_h"] = formatting.HumanBytes(float64(size))
	}
	op.logFor("usage_cap", in.Name, "", field{Key: "cap_bytes", Value: shown})
	return out, nil
}

type bulkInput struct {
	Action  string   `json:"action"`
	Names   []string `json:"names"`
	Expiry  string   `json:"expiry" def:"never"`
	At      string   `json:"at" def:""`
	Confirm string   `json:"confirm" def:""`
}

func bulkClients(ctx context.Context, op OpContext, in bulkInput) (any, error) {
	action := strings.TrimSpace(in.Action)
	if !slices.Contains([]string{"enable", "disable", "expiry", "rewrite-dns", "remove"}, action) {
		return nil, fail("invalid_action", "Choose a bulk action.", 400)
	}
	var names []string
	for _, n := range in.Names {
		if n = strings.TrimSpace(n); n != "" && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil, fail("empty_selection", "Select at least one client first.", 400)
	}
	var expires int64
	if action == "expiry" {
		var err error
		if expires, err = parseExpiry(op, in.Expiry, in.At); err != nil {
			return nil, err
		}
	}
	if action == "remove" && strings.TrimSpace(in.Confirm) != strconv.Itoa(len(names)) {
		return nil, fail("confirmation_mismatch", "Type the number of selected clients to confirm removal.", 400)
	}
	results, reveal := []map[string]any{}, false
	add := func(name, problem string) map[string]any {
		row := map[string]any{"name": name, "ok": problem == "", "error": problem}
		results = append(results, row)
		return row
	}
	answer := func() (any, error) {
		return map[string]any{"action": action, "results": results, "revoke_reveal": reveal}, nil
	}
	snap, err := op.Snapshot(ctx)
	if err != nil {
		for _, n := range names {
			add(n, err.Error())
		}
		return answer()
	}
	existing := map[string]map[string]any{}
	for _, c := range rows(snap["clients"]) {
		existing[str(c["name"])] = c
	}
	// usable notes why a name cannot be used, and says whether it can.
	usable := func(name string) bool {
		switch {
		case !ValidClientName(name):
			add(clientmeta.Cut(name, 40), "Invalid client name")
		case existing[name] == nil:
			add(name, "Client not found")
		default:
			return true
		}
		return false
	}
	if action == "rewrite-dns" {
		bulkDNS(ctx, op, names, usable, add)
		return answer()
	}
	changed, anyOK := false, false
	for _, name := range names {
		if !usable(name) {
			continue
		}
		verb := map[string]string{"enable": "on", "disable": "off", "remove": "remove"}[action]
		switch {
		case action == "expiry":
			if err := op.Meta.SetExpiry(name, expires); err != nil {
				return nil, err
			}
			op.Cache.Drop("client:" + name)
			op.logFor("expiry", name, "", field{Key: "expires", Value: orNever(expires)})
			add(name, "")
			changed = true
			continue
		case action == "enable" && expired(op, name):
			problem := "Expired: set a new expiry first"
			op.logFor("enable", name, "error: "+problem)
			add(name, problem)
			continue
		case action == "disable" && asksFrom(op, existing[name]):
			op.logFor("disable", name, "refused: the device that asks")
			add(name, ownDevice)
			continue
		}
		if _, err := op.helperText(ctx, verb, name); err != nil {
			op.logFor(action, name, "error: "+err.Error())
			add(name, err.Error())
			continue
		}
		op.logFor(action, name, "")
		op.Cache.Drop("client:" + name)
		changed, reveal = true, reveal || verb != "on"
		problem := ""
		if verb == "off" {
			if err := op.Invites.RevokeClient(name); err != nil {
				op.logFor("disable", name, "error: invite link stayed: "+err.Error())
				problem = "Disabled, but its invite link still works."
			}
		}
		row := add(name, problem)
		anyOK = anyOK || problem == ""
		if verb == "remove" {
			if warnings := endAccess(op, name); warnings != nil {
				row["warnings"] = warnings
			}
			op.Meta.Forget(name)
		}
	}
	if changed {
		op.dropState()
	}
	if action == "remove" && anyOK {
		op.zoneReconcile(ctx)
	}
	return answer()
}

// bulkDNS writes the DNS servers into the saved profiles again, in one call.
func bulkDNS(ctx context.Context, op OpContext, names []string, usable func(string) bool, add func(string, string) map[string]any) {
	var valid []string
	args := []string{"dns-rewrite"}
	keys := []string{}
	for _, n := range names {
		if ValidClientName(n) && op.exists(ctx, n) {
			valid, args, keys = append(valid, n), append(args, "client="+n), append(keys, "client:"+n)
		}
	}
	var res map[string]any
	var err error
	if len(valid) > 0 {
		res, err = op.helperJSON(ctx, args...)
	}
	changed, skipped := texts(res["clients_changed"]), texts(res["skipped_split"])
	if len(valid) > 0 && err == nil {
		if len(changed)+len(skipped) > 0 {
			keys = append(keys, "dns-bypass")
		}
		op.dropState(keys...)
	}
	for _, n := range names {
		switch {
		case !slices.Contains(valid, n):
			usable(n)
		case err != nil:
			op.logFor("dns_rewrite", n, "error: "+err.Error())
			add(n, err.Error())
		case slices.Contains(skipped, n):
			op.logFor("dns_rewrite", n, "skipped: split tunnel")
			add(n, "Split tunnel clients have no DNS line")
		default:
			yes := "no"
			if slices.Contains(changed, n) {
				yes = "yes"
			}
			op.logFor("dns_rewrite", n, "", field{Key: "changed", Value: yes})
			add(n, "")
		}
	}
}

func (o OpContext) exists(ctx context.Context, name string) bool {
	c, err := o.findClient(ctx, name)
	return err == nil && c != nil
}

type ConfigInput struct {
	Name  string `json:"name"`
	LogAs string `json:"log_as" def:""`
}

// GetConfig is the profile of a device, unless the device made its own key.
func GetConfig(ctx context.Context, op OpContext, in ConfigInput) (any, error) {
	if err := checkName(in.Name); err != nil {
		return nil, err
	}
	conf, err := op.helperText(ctx, "conf", in.Name)
	if err != nil {
		text := err.Error()
		if text == "" {
			text = "Client not found."
		}
		return nil, fail("not_found", text, 404)
	}
	if !strings.Contains(conf, "PrivateKey") {
		return nil, fail("own_key", ownKey, 409)
	}
	if in.LogAs != "" {
		op.logFor(in.LogAs, in.Name, "")
	}
	return map[string]any{"name": in.Name, "config": conf}, nil
}

var digits = regexp.MustCompile(`\d+|\D+`)

// naturalLess sorts pc2 before pc10.
func naturalCompare(a, b string) int {
	x, y := digits.FindAllString(strings.ToLower(a), -1), digits.FindAllString(strings.ToLower(b), -1)
	isNum := func(s string) bool { return s[0] >= '0' && s[0] <= '9' }
	for i := range min(len(x), len(y)) {
		p, q := x[i], y[i]
		if i == 0 && isNum(p) != isNum(q) { // a number at the start comes first
			if isNum(p) {
				return -1
			}
			return 1
		}
		if isNum(p) && isNum(q) {
			p, q = strings.TrimLeft(p, "0"), strings.TrimLeft(q, "0")
			if len(p) != len(q) {
				return len(p) - len(q)
			}
		}
		if c := strings.Compare(p, q); c != 0 {
			return c
		}
	}
	return len(x) - len(y)
}

type exportInput struct {
	Names []string `json:"names" def:""`
}

func exportCSV(ctx context.Context, op OpContext, in exportInput) (any, error) {
	now := op.nowSecs()
	list, err := clientRows(ctx, op, false, now)
	if err != nil {
		return nil, err
	}
	if len(in.Names) > 0 {
		list = slices.DeleteFunc(list, func(r map[string]any) bool {
			return !slices.ContainsFunc(in.Names, func(n string) bool { return strings.TrimSpace(n) == r["name"] })
		})
	}
	slices.SortStableFunc(list, func(a, b map[string]any) int { return naturalCompare(str(a["name"]), str(b["name"])) })
	month := map[string]history.Traffic{}
	if op.History != nil {
		from, to := history.MonthBounds(int64(now))
		if got, err := op.History.TrafficBetween(from, to); err == nil {
			month = got
		}
	}
	var out bytes.Buffer
	w := csv.NewWriter(&out)
	w.UseCRLF = true
	_ = w.Write([]string{"name", "ip", "type", "owner", "note", "created", "last_seen", "traffic_this_month"})
	for _, r := range list {
		seen := "never"
		if asInt64(r["last_seen"]) != 0 {
			seen = str(r["handshake_abs"])
		}
		used := month[str(r["name"])]
		_ = w.Write([]string{str(r["name"]), str(r["ip"]), str(r["type"]), str(r["owner"]), str(r["note"]),
			str(r["created"]), seen, formatting.HumanBytes(float64(used.RX + used.TX))})
	}
	w.Flush()
	op.logFor("clients_export", "", "ok", field{Key: "clients", Value: len(list)})
	return map[string]any{"csv_text": out.String(), "count": len(list)}, nil
}

func sheetLive(ctx context.Context, op OpContext, in nameInput) (any, error) {
	if err := checkName(in.Name); err != nil {
		return nil, err
	}
	base := op.Cache.Get("client:"+in.Name, clientTTL, func() (map[string]any, error) { return sheet(ctx, op, in.Name) })
	if len(base) == 0 {
		return nil, fail("unavailable", "Client status unavailable", 502)
	}
	if base["_missing"] == true {
		return nil, fail("not_found", "No such client.", 404)
	}
	snap, err := op.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	rate := op.currentRates(snap)[str(base["_pubkey"])]
	out := map[string]any{
		"up": pyFloat(rate.RXBps), "down": pyFloat(rate.TXBps), "up_h": RateH(rate.RXBps), "down_h": RateH(rate.TXBps),
	}
	for k, v := range base {
		if !strings.HasPrefix(k, "_") {
			out[k] = v
		}
	}
	return map[string]any{"payload": out}, nil
}

func (o OpContext) currentRates(snap map[string]any) map[string]PeerRate {
	if o.Rates == nil {
		return nil
	}
	var samples []PeerSample
	for _, p := range rows(snap["peers"]) {
		samples = append(samples, PeerSample{PubKey: str(p["pubkey"]), RX: asInt64(p["rx"]), TX: asInt64(p["tx"])})
	}
	return o.Rates.Update(samples, float64(time.Now().UnixNano())/1e9)
}

func refs(clients []map[string]any) []clientmeta.ClientRef {
	out := make([]clientmeta.ClientRef, 0, len(clients))
	for _, c := range clients {
		out = append(out, clientmeta.ClientRef{Name: str(c["name"]), PubKey: str(c["pubkey"])})
	}
	return out
}

func sheet(ctx context.Context, op OpContext, name string) (map[string]any, error) {
	c, err := op.findClient(ctx, name)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return map[string]any{"_missing": true}, nil
	}
	snap, err := op.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	now := op.now()
	var seen map[string]int64
	if op.History != nil {
		seen, _ = op.History.LastSeen()
	}
	var peer map[string]any
	for _, p := range rows(snap["peers"]) {
		if str(p["pubkey"]) == str(c["pubkey"]) {
			peer = p
			break
		}
	}
	endpoint := str(peer["endpoint"])
	if endpoint == "(none)" {
		endpoint = ""
	}
	shake, enabled := asInt64(peer["handshake"]), truthy(c["enabled"])
	last, ago := max(shake, seen[name]), "never"
	if last != 0 {
		ago = formatting.Ago(last, now)
	}
	tunnels, _ := op.Meta.TunnelsFor(ctx, refs(rows(snap["clients"])), true)
	st := op.netStatus(ctx)
	var lan any
	for _, s := range rows(st["split_clients"]) {
		if str(s["name"]) == name {
			lan = truthy(s["has_lan"])
			break
		}
	}
	rx, tx := asInt64(peer["rx"]), asInt64(peer["tx"])
	entry := op.Meta.Load()[name]
	kind := str(entry["type"])
	if kind == "" {
		kind = "other"
	}
	conf, err := op.helperText(ctx, "conf", name)
	bypass := op.dnsBypass(ctx)
	dns := dnsbypass.ClassifyDNS(dnsbypass.ByName(bypass)[name], entry)
	servers := texts(bypass["dns_servers"])
	return map[string]any{
		"name": name, "enabled": enabled, "online": shake != 0 && now-shake < onlineSecs && enabled,
		"state": "", "state_text": "",
		"handshake": shake, "handshake_ago": ago, "handshake_abs": formatting.AbsTime(last), "endpoint": endpoint,
		"ip": str(c["ip"]), "ip6": str(c["ip6"]), "rx": rx, "tx": tx,
		"rx_h": formatting.HumanBytes(float64(rx)), "tx_h": formatting.HumanBytes(float64(tx)),
		"tunnel": str(tunnels[name]["tunnel"]), "type": kind, "type_guessed": str(entry["type_source"]) != "set",
		"note": str(entry["note"]), "owner": str(entry["owner"]),
		"dns_state": dns.DNSState, "dns_label": dns.DNSLabel, "dns_config": dns.DNSConfig, "dns_servers": servers,
		"lan_access": lan, "lan_global": truthy(st["lan_access"]),
		"profile_available": err == nil && strings.Contains(conf, "PrivateKey"), "_pubkey": str(c["pubkey"]),
	}, nil
}

func (o OpContext) dnsBypass(ctx context.Context) map[string]any {
	return o.Cache.Get("dns-bypass", time.Minute, func() (map[string]any, error) { return o.helperJSON(ctx, "dns-bypass-status") })
}
