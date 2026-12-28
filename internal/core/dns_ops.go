package core

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mrzta/opsdesk/internal/helper"
)

// DNS settings, the internal zone, and the lists of blocked names.

const rawOut = ", raw:dict[str, Any]"

// RegisterDNS registers them.
func RegisterDNS(r *Registry) {
	define(r, "dns.fix_stale", ModeWrite, "Rewrite the DNS line of client configs whose DNS differs from the server's.",
		"helper_failed", "clients_changed:tuple[str, ...], backup:str"+rawOut, dnsFixStale)
	define(r, "dns.check", ModeRead, "Test reachability of one or more DNS servers against a test domain.",
		"helper_failed", "results:list[dict[str, Any]]", dnsCheck)
	define(r, "dns.save", ModeWrite, "Save the default primary and secondary DNS servers for new clients.",
		"helper_failed", "dns1:str, dns2:str, backup:str"+rawOut, dnsSave)
	define(r, "dns.rewrite", ModeWrite, "Rewrite the DNS line of selected client configurations to match the server.",
		"invalid_clients helper_failed", "clients_changed:tuple[str, ...], skipped_split:tuple[str, ...], backup:str"+rawOut, dnsRewrite)
	define(r, "dns.zone_enable", ModeWrite, "Enable the internal VPN DNS zone and reconcile automatic client records.",
		"helper_failed", "raw:dict[str, Any]", zoneEnable)
	define(r, "dns.zone_disable", ModeWrite, "Disable the internal VPN DNS zone.",
		"helper_failed", "raw:dict[str, Any]", zoneDisable)
	define(r, "dns.zone_reconcile", ModeWrite, "Reconcile automatic internal DNS zone records against current WireGuard clients.",
		"helper_failed", "added:tuple[str, ...], removed:tuple[str, ...]"+rawOut, zoneReconcileNow)
	define(r, "dns.zone_add_record", ModeWrite, "Add a manual DNS record to the internal VPN zone.",
		"helper_failed", "domain:str, answer:str"+rawOut, zoneAddRecord)
	define(r, "dns.zone_delete_record", ModeWrite, "Delete a manual DNS record from the internal VPN zone.",
		"helper_failed", "domain:str"+rawOut, zoneDeleteRecord)
	define(r, "dns.zone_update_record", ModeWrite, "Edit one internal DNS record in one step, keeping the old record when the new one is refused.",
		"not_found helper_failed", "domain:str, answer:str, old_domain:str, old_answer:str"+rawOut, zoneUpdateRecord)
	define(r, "dns.zone_apply_client_dns", ModeWrite, "Point client DNS at the server VPN address and rewrite selected client configs with the zone.",
		"invalid_name zone_not_set helper_failed", "vpn_ip:str, clients_changed:tuple[str, ...], save:dict[str, Any], rewrite:dict[str, Any]", zoneApplyClientDNS)
	define(r, "dns.server_save", ModeWrite, "Save one section (upstreams, blocking, or allowlist) of dnsmasq DNS server settings.",
		"invalid_part helper_failed", "blocked:int, list_errors:tuple[str, ...]"+rawOut, dnsServerSave)
	define(r, "dns.lists_update", ModeWrite, "Download and rebuild the configured DNS ad-blocking lists.",
		"helper_failed", "blocked:int, skipped:bool, list_errors:tuple[str, ...]"+rawOut, dnsListsUpdate)
	define(r, "dns.lookup", ModeRead, "Check whether a domain is blocked, allowed, or resolved by the VPN DNS server.",
		"lookup_failed", "name:str, blocked:bool, matched:str, blocked_by:tuple[str, ...], allowed_by:str, answer_detail:str"+rawOut, dnsLookup)
	define(r, "dns.pause", ModeWrite, "Pause DNS ad blocking for a chosen duration, or resume it immediately.",
		"invalid_choice helper_failed", "minutes:int, paused_until:int"+rawOut, dnsPause)
	define(r, "dns.allow_site", ModeWrite, "Add one domain name to the DNS ad-blocking allowlist.",
		"invalid_site helper_failed", "name:str, already_allowed:bool", dnsAllowSite)
}

type none struct{}

// order is one call of the root helper that changes something: what to log when it fails, and what to say.
type order struct {
	action, name string // of the log line
	sorry        string // before the helper's own words
	status       int    // 0: 502
	stdin        []byte
	timeout      time.Duration
	extra        []field // logged with a failure
}

func (o OpContext) order(ctx context.Context, x order, argv ...string) (map[string]any, error) {
	res, err := o.helperTold(ctx, x.stdin, x.timeout, argv...)
	if err != nil {
		if x.action != "" {
			o.logFor(x.action, x.name, "error: "+err.Error(), x.extra...)
		}
		if x.status == 0 {
			x.status = 502
		}
		return nil, fail("helper_failed", x.sorry+err.Error(), x.status)
	}
	return res, nil
}

// helperTold is helperJSON with something on stdin (secrets never go on a command line) or more time.
func (o OpContext) helperTold(ctx context.Context, stdin []byte, timeout time.Duration, argv ...string) (map[string]any, error) {
	if timeout > 0 {
		var stop context.CancelFunc
		ctx, stop = context.WithTimeout(ctx, timeout)
		defer stop()
	}
	if stdin == nil {
		return o.helperJSON(ctx, argv...)
	}
	if o.Helper == nil {
		return nil, &helper.HelperError{Message: "helper not configured"}
	}
	data, err := o.Helper.Call(ctx, argv, stdin)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	return out, json.Unmarshal(data, &out)
}

// forget drops the remembered answers of the helper, or of one command, so that a change shows at once.
func (o OpContext) forget(command string) {
	if c, ok := o.Helper.(*helper.CachedClient); ok {
		c.Invalidate(command)
	}
}

func (o OpContext) forgetDNS() {
	o.forget("")
	o.Cache.Drop("dns-bypass")
}

// shown is a value from the helper as text; missing or empty: otherwise.
func shown(v any, otherwise string) string {
	if !truthy(v) {
		return otherwise
	}
	if n, ok := v.(float64); ok {
		return strconv.FormatFloat(n, 'f', -1, 64)
	}
	return str(v)
}

func joined(names []string) string {
	if len(names) == 0 {
		return "-"
	}
	return strings.Join(names, ",")
}

func has(m map[string]any, key string, otherwise any) any {
	if v, ok := m[key]; ok {
		return v
	}
	return otherwise
}

func dnsFixStale(ctx context.Context, op OpContext, _ none) (any, error) {
	res, err := op.order(ctx, order{action: "dns_fix_stale", sorry: "Could not fix client DNS: "}, "dns-fix-stale")
	if err != nil {
		return nil, err
	}
	changed := texts(res["clients_changed"])
	op.forgetDNS()
	op.logAction("dns_fix_stale", "ok", field{Key: "clients", Value: joined(changed)}, field{Key: "backup", Value: shown(res["backup"], "-")})
	return map[string]any{"clients_changed": changed, "backup": str(res["backup"]), "raw": res}, nil
}

type dnsCheckInput struct {
	Servers  []string `json:"servers"`
	TestName string   `json:"test_name" def:"example.com"`
}

func orExample(name string) string {
	if name = strings.TrimSpace(name); name == "" {
		return "example.com"
	}
	return name
}

func dnsCheck(ctx context.Context, op OpContext, in dnsCheckInput) (any, error) {
	results, asked, result := []map[string]any{}, []string{}, "ok"
	for _, server := range in.Servers {
		if server = strings.TrimSpace(server); server == "" {
			continue
		}
		res, err := op.order(ctx, order{action: "dns_check", sorry: "DNS check failed: ", status: 400}, "dns-check", server, orExample(in.TestName))
		if err != nil {
			return nil, err
		}
		if !truthy(res["reachable"]) {
			result = "unreachable"
		}
		results, asked = append(results, res), append(asked, str(res["server"]))
	}
	op.logAction("dns_check", result, field{Key: "servers", Value: strings.Join(asked, ",")})
	return map[string]any{"results": results}, nil
}

type dnsSaveInput struct {
	DNS1     string `json:"dns1"`
	DNS2     string `json:"dns2" def:""`
	Override bool   `json:"override" def:"false"`
	TestName string `json:"test_name" def:"example.com"`
}

func dnsSave(ctx context.Context, op OpContext, in dnsSaveInput) (any, error) {
	dns1, dns2 := strings.TrimSpace(in.DNS1), strings.TrimSpace(in.DNS2)
	res, err := op.order(ctx, order{action: "dns_save", sorry: "Could not save DNS settings: ",
		extra: []field{{Key: "dns1", Value: dns1}, {Key: "dns2", Value: shown(dns2, "-")}}},
		"dns-save", "dns1="+dns1, "dns2="+shown(dns2, "none"), "override="+onOff(in.Override), "test="+orExample(in.TestName))
	if err != nil {
		return nil, err
	}
	op.forgetDNS()
	dns1 = str(has(res, "dns1", dns1))
	op.logAction("dns_save", "ok", field{Key: "dns1", Value: dns1}, field{Key: "dns2", Value: shown(res["dns2"], "-")},
		field{Key: "override", Value: onOff(in.Override)}, field{Key: "backup", Value: str(has(res, "backup", "-"))})
	return map[string]any{"dns1": dns1, "dns2": str(res["dns2"]), "backup": str(res["backup"]), "raw": res}, nil
}

type clientsInput struct {
	Clients []string `json:"clients"`
}

func dnsRewrite(ctx context.Context, op OpContext, in clientsInput) (any, error) {
	if len(in.Clients) == 0 || !allValid(in.Clients) {
		return nil, fail("invalid_clients", "Choose at least one client (check the name is valid).", 400)
	}
	argv := []string{"dns-rewrite"}
	for _, n := range in.Clients {
		argv = append(argv, "client="+n)
	}
	res, err := op.order(ctx, order{action: "dns_rewrite", sorry: "Could not rewrite client DNS: "}, argv...)
	if err != nil {
		return nil, err
	}
	changed, skipped := texts(res["clients_changed"]), texts(res["skipped_split"])
	op.forgetDNS()
	op.logAction("dns_rewrite", "ok", field{Key: "clients", Value: joined(changed)}, field{Key: "skipped", Value: joined(skipped)},
		field{Key: "backup", Value: shown(res["backup"], "-")})
	return map[string]any{"clients_changed": changed, "skipped_split": skipped, "backup": str(res["backup"]), "raw": res}, nil
}

func allValid(names []string) bool {
	return !slices.ContainsFunc(names, func(n string) bool { return !ValidClientName(n) })
}

func domainName(text string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(text)), ".")
}

type zoneEnableInput struct {
	Zone string `json:"zone" def:""`
}

func zoneEnable(ctx context.Context, op OpContext, in zoneEnableInput) (any, error) {
	argv := []string{"zone-enable"}
	if zone := domainName(in.Zone); zone != "" {
		argv = append(argv, "zone="+zone)
	}
	return op.zoneSwitch(ctx, "zone_enable", "Could not enable internal DNS zone: ", argv)
}

func zoneDisable(ctx context.Context, op OpContext, _ none) (any, error) {
	return op.zoneSwitch(ctx, "zone_disable", "Could not disable internal DNS zone: ", []string{"zone-disable"})
}

func (o OpContext) zoneSwitch(ctx context.Context, action, sorry string, argv []string) (any, error) {
	res, err := o.order(ctx, order{action: action, sorry: sorry}, argv...)
	if err != nil {
		return nil, err
	}
	o.forgetDNS()
	o.logAction(action, "ok")
	return map[string]any{"raw": res}, nil
}

func zoneReconcileNow(ctx context.Context, op OpContext, _ none) (any, error) {
	res, err := op.order(ctx, order{action: "zone_reconcile", sorry: "Could not reconcile zone records: "}, "zone-reconcile")
	if err != nil {
		return nil, err
	}
	added, removed := texts(res["added"]), texts(res["removed"])
	op.forgetDNS()
	op.logAction("zone_reconcile", "ok", field{Key: "added", Value: strconv.Itoa(len(added))}, field{Key: "removed", Value: strconv.Itoa(len(removed))})
	return map[string]any{"added": added, "removed": removed, "raw": res}, nil
}

type zoneAddInput struct {
	Name   string `json:"name"`
	Answer string `json:"answer"`
	Type   string `json:"rtype" def:"A"`
}

func zoneAddRecord(ctx context.Context, op OpContext, in zoneAddInput) (any, error) {
	name, answer, kind := strings.TrimSpace(in.Name), strings.TrimSpace(in.Answer), strings.ToUpper(strings.TrimSpace(in.Type))
	res, err := op.order(ctx, order{action: "zone_add", name: name, sorry: "Could not add DNS record: "},
		"zone-add", "name="+name, "answer="+answer, "type="+kind)
	if err != nil {
		return nil, err
	}
	op.forgetDNS()
	op.logFor("zone_add", name, "ok", field{Key: "answer", Value: answer}, field{Key: "type", Value: kind})
	record, _ := res["record"].(map[string]any)
	return map[string]any{"domain": has(record, "domain", name), "answer": has(record, "answer", answer), "raw": res}, nil
}

type zoneDeleteInput struct {
	Name   string `json:"name"`
	Answer string `json:"answer" def:""`
}

func zoneDeleteRecord(ctx context.Context, op OpContext, in zoneDeleteInput) (any, error) {
	name, argv := strings.TrimSpace(in.Name), []string{"zone-delete"}
	argv = append(argv, "name="+name)
	if answer := strings.TrimSpace(in.Answer); answer != "" {
		argv = append(argv, "answer="+answer)
	}
	res, err := op.order(ctx, order{action: "zone_delete", name: name, sorry: "Could not delete DNS record: "}, argv...)
	if err != nil {
		return nil, err
	}
	op.forgetDNS()
	op.logFor("zone_delete", name, "ok")
	deleted, _ := res["deleted"].(map[string]any)
	return map[string]any{"domain": has(deleted, "domain", name), "raw": res}, nil
}

type zoneUpdateInput struct {
	Name      string `json:"name"`
	Answer    string `json:"answer" def:""`
	NewName   string `json:"new_name" def:""`
	NewAnswer string `json:"new_answer" def:""`
	Type      string `json:"rtype" def:""`
}

// zoneUpdateRecord adds the new record before it removes the old one: a refused one changes nothing.
func zoneUpdateRecord(ctx context.Context, op OpContext, in zoneUpdateInput) (any, error) {
	zs, err := op.order(ctx, order{action: "zone_update", sorry: "Could not read the internal DNS records: "}, "zone-status")
	if err != nil {
		return nil, err
	}
	want, answer := domainName(in.Name), strings.TrimSpace(in.Answer)
	if zone := domainName(str(zs["zone"])); want != "" && !strings.Contains(want, ".") && zone != "" {
		want += "." + zone
	}
	var match map[string]any
	for _, r := range rows(zs["records"]) {
		if r["source"] != "auto" && domainName(str(r["domain"])) == want && (answer == "" || str(r["answer"]) == answer) {
			match = r
			break
		}
	}
	if match == nil {
		op.logFor("zone_update", want, "error: not found")
		return nil, fail("not_found", "No manual DNS record matches "+shown(want, "that name")+".", 404)
	}
	or := func(text, otherwise string) string { return shown(strings.TrimSpace(text), otherwise) }
	oldDomain, oldAnswer, oldType := domainName(or(str(match["domain"]), want)), str(match["answer"]), strings.ToUpper(or(str(match["kind"]), "A"))
	name, newAnswer, kind := or(in.NewName, oldDomain), or(in.NewAnswer, oldAnswer), or(strings.ToUpper(in.Type), oldType)
	out := map[string]any{"old_domain": oldDomain, "old_answer": oldAnswer}
	if domainName(name) == oldDomain && newAnswer == oldAnswer && kind == oldType {
		out["domain"], out["answer"] = oldDomain, oldAnswer
		out["raw"] = map[string]any{"ok": true, "record": map[string]any{"domain": oldDomain, "answer": oldAnswer, "kind": oldType}}
		return out, nil
	}
	added, err := op.order(ctx, order{action: "zone_update", name: oldDomain, sorry: "Could not change the DNS record: ",
		extra: []field{{Key: "new_name", Value: name}}}, "zone-add", "name="+name, "answer="+newAnswer, "type="+kind)
	if err != nil {
		return nil, err
	}
	deleted, err := op.helperJSON(ctx, "zone-delete", "name="+oldDomain, "answer="+oldAnswer)
	if err != nil {
		undone := "rolled back"
		if _, failed := op.helperJSON(ctx, "zone-delete", "name="+name, "answer="+newAnswer); failed != nil {
			undone = "rollback failed"
		}
		op.forgetDNS()
		op.logFor("zone_update", oldDomain, "error: "+err.Error()+" ("+undone+")", field{Key: "new_name", Value: name})
		return nil, fail("helper_failed", "Could not remove the old DNS record ("+oldDomain+"; "+undone+"): "+err.Error(), 502)
	}
	record, _ := added["record"].(map[string]any)
	domain, answerNow := or(str(record["domain"]), name), or(str(record["answer"]), newAnswer)
	op.forgetDNS()
	op.logFor("zone_update", oldDomain, "ok", field{Key: "new_name", Value: domain}, field{Key: "answer", Value: oldAnswer},
		field{Key: "new_answer", Value: answerNow}, field{Key: "deleted", Value: pyBool(truthy(deleted["deleted"]))})
	out["domain"], out["answer"], out["raw"] = domain, answerNow, added
	return out, nil
}

// pyBool is how the action log has always written it.
func pyBool(on bool) string {
	if on {
		return "True"
	}
	return "False"
}

type zoneApplyInput struct {
	Clients []string `json:"clients" def:""`
	Split   []string `json:"split_clients" def:""`
}

func zoneApplyClientDNS(ctx context.Context, op OpContext, in zoneApplyInput) (any, error) {
	zs, err := op.order(ctx, order{action: "zone_apply_dns", sorry: "Could not read DNS zone settings: "}, "zone-status")
	if err != nil {
		return nil, err
	}
	server, _ := zs["server"].(map[string]any)
	ip, zone := shown(zs["vpn_ip"], str(server["vpn_ip"])), str(zs["zone"])
	switch {
	case ip == "":
		return nil, fail("helper_failed", "Could not determine the server VPN address.", 502)
	case zone == "":
		return nil, fail("zone_not_set", "Set an internal DNS zone first.", 400)
	case !allValid(in.Clients) || !allValid(in.Split):
		return nil, fail("invalid_name", "Invalid client name.", 400)
	}
	saved, err := op.order(ctx, order{action: "zone_apply_dns", sorry: "Could not set the client DNS to " + ip + ": "},
		"dns-save", "dns1="+ip, "dns2=none", "override=on", "test=example.com")
	if err != nil {
		return nil, err
	}
	rewritten := map[string]any{"clients_changed": []any{}, "skipped_split": []any{}}
	if len(in.Clients)+len(in.Split) > 0 {
		argv := []string{"dns-rewrite", "search=" + zone}
		for _, n := range in.Clients {
			argv = append(argv, "client="+n)
		}
		for _, n := range in.Split {
			argv = append(argv, "split_client="+n)
		}
		rewritten, err = op.order(ctx, order{action: "zone_apply_dns", sorry: "DNS saved to " + ip + " but rewriting clients failed: ",
			extra: []field{{Key: "dns1", Value: ip}}}, argv...)
	}
	op.forgetDNS() // also when only the first half worked
	if err != nil {
		return nil, err
	}
	changed := texts(rewritten["clients_changed"])
	op.logAction("zone_apply_dns", "ok", field{Key: "dns1", Value: ip}, field{Key: "clients", Value: joined(changed)})
	return map[string]any{"vpn_ip": ip, "clients_changed": changed, "save": saved, "rewrite": rewritten}, nil
}

type dnsServerInput struct {
	Part      string   `json:"part"`
	Upstreams []string `json:"upstreams" def:""`
	Blocking  bool     `json:"blocking" def:"false"`
	Nightly   bool     `json:"nightly" def:"false"`
	Lists     []string `json:"lists" def:""`
	Allow     []string `json:"allow" def:""`
}

func dnsServerSave(ctx context.Context, op OpContext, in dnsServerInput) (any, error) {
	list := func(l []string) []string { return append([]string{}, l...) } // never null
	var settings map[string]any
	switch in.Part {
	case "upstreams":
		settings = map[string]any{"upstreams": list(in.Upstreams)}
	case "blocking":
		settings = map[string]any{"blocking": in.Blocking, "nightly": in.Nightly, "lists": list(in.Lists)}
	case "allow":
		settings = map[string]any{"allow": list(in.Allow)}
	default:
		return nil, fail("invalid_part", "Unknown settings.", 400)
	}
	part := field{Key: "part", Value: in.Part}
	res, err := op.dnsServer(ctx, order{action: "dns_server_save", sorry: "DNS settings not saved: ", extra: []field{part}}, settings)
	if err != nil {
		return nil, err
	}
	blocked := asInt64(res["blocked"])
	op.logAction("dns_server_save", "ok", part, field{Key: "blocked", Value: strconv.FormatInt(blocked, 10)})
	return map[string]any{"blocked": blocked, "list_errors": texts(res["list_errors"]), "raw": res}, nil
}

func (o OpContext) dnsServer(ctx context.Context, x order, settings map[string]any) (map[string]any, error) {
	var err error
	if x.stdin, err = json.Marshal(settings); err != nil {
		return nil, err
	}
	res, err := o.order(ctx, x, "dns-server-save")
	if err == nil {
		o.forget("")
	}
	return res, err
}

func dnsListsUpdate(ctx context.Context, op OpContext, _ none) (any, error) {
	res, err := op.order(ctx, order{action: "dns_lists_update", sorry: "Could not update the blocklists: "}, "dns-lists-update")
	if err != nil {
		return nil, err
	}
	op.forget("")
	blocked := asInt64(res["blocked"])
	op.logAction("dns_lists_update", "ok", field{Key: "blocked", Value: strconv.FormatInt(blocked, 10)})
	return map[string]any{"blocked": blocked, "skipped": truthy(res["skipped"]), "list_errors": texts(res["list_errors"]), "raw": res}, nil
}

func dnsLookup(ctx context.Context, op OpContext, in nameInput) (any, error) {
	res, err := op.helperJSON(ctx, "dns-lookup", strings.TrimSpace(in.Name))
	if err != nil {
		return nil, fail("lookup_failed", "Could not look that up: "+err.Error(), 400)
	}
	answer, _ := res["answer"].(map[string]any)
	return map[string]any{
		"name": str(res["name"]), "blocked": truthy(res["blocked"]), "matched": str(res["matched"]),
		"blocked_by": texts(res["blocked_by"]), "allowed_by": str(res["allowed_by"]), "answer_detail": str(answer["detail"]), "raw": res,
	}, nil
}

type choiceInput struct {
	Choice string `json:"choice"`
}

// minutesUntilTomorrow is until 06:00, server time, at most a day.
func minutesUntilTomorrow(now time.Time) int {
	y, m, d := now.Date()
	return max(1, min(24*60, int(time.Date(y, m, d+1, 6, 0, 0, 0, now.Location()).Sub(now).Minutes())))
}

func dnsPause(ctx context.Context, op OpContext, in choiceInput) (any, error) {
	minutes := 0
	switch in.Choice {
	case "resume":
	case "tomorrow":
		minutes = minutesUntilTomorrow(time.Unix(op.now(), 0))
	case "5":
		minutes = 5
	case "60":
		minutes = 60
	default:
		return nil, fail("invalid_choice", "Choose how long to pause for.", 400)
	}
	said := field{Key: "minutes", Value: strconv.Itoa(minutes)}
	res, err := op.order(ctx, order{action: "dns_pause", sorry: "Could not change ad blocking: ", extra: []field{said}},
		"dns-pause", strconv.Itoa(minutes))
	if err != nil {
		return nil, err
	}
	op.forget("")
	op.logAction("dns_pause", "ok", said)
	return map[string]any{"minutes": minutes, "paused_until": asInt64(res["paused_until"]), "raw": res}, nil
}

func dnsAllowSite(ctx context.Context, op OpContext, in nameInput) (any, error) {
	name := domainName(in.Name)
	if name == "" || utf8.RuneCountInString(name) > 253 {
		return nil, fail("invalid_site", "No site given.", 400)
	}
	st, err := op.order(ctx, order{action: "dns_allow_site", name: name, sorry: "Could not read the current allowlist: "}, "dns-server-status")
	if err != nil {
		return nil, err
	}
	allowed := texts(st["allow"])
	if slices.Contains(allowed, name) {
		return map[string]any{"name": name, "already_allowed": true}, nil
	}
	if _, err := op.dnsServer(ctx, order{action: "dns_allow_site", name: name, sorry: "Could not allow " + name + ": "},
		map[string]any{"allow": append(allowed, name)}); err != nil {
		return nil, err
	}
	op.logFor("dns_allow_site", name, "ok")
	return map[string]any{"name": name, "already_allowed": false}, nil
}
