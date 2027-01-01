package core

import (
	"context"
	"math"
	"net/netip"
	"regexp"
	"time"

	"github.com/mrzta/opsdesk/internal/history"
)

const onlineSecs = 180 // after its last handshake

var (
	clientNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$`)
	onlyDigits   = regexp.MustCompile(`^[0-9]+$`)
)

func validName(name string) bool {
	return name != "server" && clientNameRe.MatchString(name) && !onlyDigits.MatchString(name)
}

type listClientsInput struct {
	WithSpark bool     `json:"with_spark" def:"true"`
	Now       *float64 `json:"now" def:"null" type:"float | None"`
}

// RegisterClients registers the list of the devices.
func RegisterClients(r *Registry) {
	define(r, "clients.list", ModeRead, "List all VPN clients with live status, metadata, traffic, and interface uptime.", "helper_failed",
		"clients:list[dict[str, Any]], time:int, interface_since:int, interface_since_ago:str, interface_since_abs:str", listClients)
}

func listClients(ctx context.Context, op OpContext, in listClientsInput) (any, error) {
	at := op.nowSecs()
	if in.Now != nil {
		at = *in.Now
	}
	list, err := clientRows(ctx, op, in.WithSpark, at)
	if err != nil {
		return nil, err
	}
	now, since, sinceAgo := int64(at), op.Status.since(ctx), ""
	if since != 0 {
		sinceAgo = ago(since, now)
	}
	return map[string]any{
		"clients": list, "time": now, "interface_since": since, "interface_since_ago": sinceAgo, "interface_since_abs": absTime(since),
	}, nil
}

func (o OpContext) dnsBypass(ctx context.Context) map[string]any {
	return o.Cache.Get(ctx, "dns-bypass", time.Minute, func(ctx context.Context) (map[string]any, error) { return o.helperJSON(ctx, "dns-bypass-status") })
}

// rates is how fast each device sends and receives now, by its key.
func (o OpContext) rates(peers []map[string]any) map[string]PeerRate {
	var samples []PeerSample
	for _, p := range peers {
		samples = append(samples, PeerSample{str(p["pubkey"]), asInt64(p["rx"]), asInt64(p["tx"])})
	}
	return o.Rates.Update(samples)
}

func byKey(list []map[string]any, key string) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, x := range list {
		out[str(x[key])] = x
	}
	return out
}

// clientRows is every device with its live status, traffic and details.
func clientRows(ctx context.Context, op OpContext, withSpark bool, at float64) ([]map[string]any, error) {
	snap, err := op.Snapshot(ctx)
	if err != nil {
		return nil, fail("helper_failed", err.Error(), 502)
	}
	clients, now, hist := rows(snap["clients"]), int64(at), op.History
	today, _ := history.DayBounds(now)
	hour0 := history.HourFloor(now) - 23*3600
	seen, day, month := hist.LastSeen(), hist.TrafficBetween(history.DayBounds(now)), hist.TrafficBetween(history.MonthBounds(now))
	hourly, lastOff, onlineStarts := hist.Hourly(hour0), hist.LastOffline(now-7*86400), hist.OnlineStarts(now-7*86400)
	connections, slowRates := hist.Connections(today), hist.RecentRates(now-150)
	known, places := op.Meta.Devices(ctx, snap, len(clients) <= 50)
	net := op.netStatus(ctx)
	hosts, ending := map[string]string{}, str(net["ending"])
	if ending != "" {
		for device, host := range hostNames(clients, known, ownNames(net), ending, op.serverHost(ctx)) {
			hosts[device] = host + "." + ending
		}
	}
	reach, err := op.rules(ctx, clients, known)
	if err != nil {
		return nil, err
	}
	dns := byKey(rows(op.dnsBypass(ctx)["clients"]), "name")
	peers := byKey(rows(snap["peers"]), "pubkey")
	liveRates := op.rates(rows(snap["peers"]))

	out := make([]map[string]any, 0, len(clients))
	for _, c := range clients {
		name, ip, ip6, enabled, created := str(c["name"]), str(c["ip"]), str(c["ip6"]), truthy(c["enabled"]), asInt64(c["created"])
		p, e := peers[str(c["pubkey"])], known[name]
		shake, rx, tx, endpoint := asInt64(p["handshake"]), asInt64(p["rx"]), asInt64(p["tx"]), str(p["endpoint"])
		if endpoint == "(none)" {
			endpoint = ""
		}
		fromHost := ""
		if from, err := netip.ParseAddrPort(endpoint); err == nil {
			fromHost = from.Addr().String()
		}
		last, age := max(shake, seen[name]), now-created
		online := enabled && shake != 0 && now-shake < onlineSecs
		lastAgo := ago(last, now)
		kind := str(e["type"])
		if typeLabels[kind] == "" {
			kind = "other"
		}
		expiry := expiryOf(e, now)
		dnsState, dnsLabel := dnsOf(dns[name], e)
		row := map[string]any{
			"name": name, "ip": ip, "ip6": ip6, "enabled": enabled, "online": online, "handshake": shake, "last_seen": last,
			"handshake_ago": lastAgo, "seen_ago": lastAgo, "last_handshake_ago": lastAgo, "handshake_abs": absTime(last), "seen_abs": absTime(last),
			"handshake_secs": "", "endpoint": endpoint, "from_host": fromHost, "from_place": places[fromHost],
			"from_display": shown(places[fromHost], fromHost), "rx": "-", "tx": "-", "rx_bytes": rx, "tx_bytes": tx, "created_ts": created,
			"created": time.Unix(created, 0).Format("2006-01-02 15:04 MST"), "display": shown(e["display_name"], name), "tunnel": str(e["tunnel"]),
			"type": kind, "type_label": typeLabels[kind], "type_guessed": e["type_source"] != "set", "note": str(e["note"]), "owner": str(e["owner"]),
			"expiry": expiry, "expiring": expiry["state"] == "active" && asInt64(expiry["left_secs"]) <= 3*86400,
			"expired_disabled": !enabled && expiry["state"] == "expired", "dns_state": dnsState, "dns_label": dnsLabel, "dns_config": texts(dns[name]["dns"]),
			"lan_only": e["tunnel"] == "split", "other_dns": dnsState == "other", "is_new": created != 0 && age >= -300 && age < 86400,
			"key_age_days": int64(0), "key_age_text": "key age unknown", "never_stale": enabled && last == 0 && created != 0 && age > 7*86400,
			"old_key": enabled && created != 0 && age > 180*86400, "this_device": asksFrom(op, c), "host": hosts[name],
			"person": str(e["person"]), "by_app": str(e["machine"]) != "", "reach": reach.row(name),
		}
		if f, there := offerOf(e); there {
			row["share"] = f.row()
		}
		if p != nil {
			row["rx"], row["tx"] = humanBytes(rx), humanBytes(tx)
		}
		if last != 0 {
			row["handshake_secs"] = max(0, now-last)
		}
		if days := max(0, age/86400); created != 0 {
			row["key_age_days"], row["key_age_text"] = days, "key "+plural(days, "day")+" old"
			if days == 0 {
				row["key_age_text"] = "key new today"
			}
		}
		row["badges"] = badges(row)

		switch {
		case !enabled:
			row["state"], row["state_text"] = "disabled", "Disabled"
		case online:
			since, sampled := onlineStarts[name]
			if !sampled {
				since = now
				if off := lastOff[name]; off != 0 {
					since = off + 60
				}
			}
			since = min(since, now)
			row["state"], row["state_text"], row["online_since"] = "online", "Online · "+durationWords(now-since), since
		case last != 0:
			row["state"], row["state_text"] = "offline", "Seen "+lastAgo
		default:
			row["state"], row["state_text"] = "never", "Never connected"
		}

		for span, used := range map[string]history.Traffic{"today": day[name], "month": month[name]} {
			row[span+"_rx"], row[span+"_tx"], row[span] = used.RX, used.TX, used.RX+used.TX
			row[span+"_down_h"], row[span+"_up_h"], row[span+"_h"] = humanBytes(used.TX), humanBytes(used.RX), humanBytes(used.RX+used.TX)
		}
		addSpark(row, hourly[name], hour0, withSpark)

		var rate PeerRate // the names are the server's: what it receives, the device sends
		if live, ok := liveRates[str(c["pubkey"])]; ok && online {
			rate = live
		} else if online {
			rate = PeerRate{slowRates[name].RX, slowRates[name].TX}
		}
		row["rate_up"], row["rate_down"], row["rate_bps"] = rate.RXBps, rate.TXBps, rate.RXBps+rate.TXBps
		row["rate_up_h"], row["rate_down_h"], row["rate_h"] = rateUnits(rate.RXBps), rateUnits(rate.TXBps), rateUnits(rate.RXBps+rate.TXBps)

		reconnects, gap := gaps(connections[name], online, now)
		row["reconnects_today"], row["longest_gap"], row["longest_gap_h"], row["reconnecting"] = reconnects, gap, "—", enabled && reconnects >= 4
		if gap != 0 {
			row["longest_gap_h"] = durationWords(gap)
		}
		out = append(out, row)
	}
	return out, nil
}

// dnsOf is whom a device asks for names, by its saved profile.
func dnsOf(profile, known map[string]any) (state, label string) {
	switch {
	case known["tunnel"] == "split" || profile["full_tunnel"] == false:
		return "own", "own DNS"
	case truthy(profile["via_server"]):
		return "via", "this server"
	case truthy(profile["dns"]):
		return "other", "other DNS"
	}
	return "unknown", "—"
}

func badges(row map[string]any) []map[string]string {
	out := []map[string]string{}
	add := func(when bool, key, kind, text string) {
		if when {
			out = append(out, map[string]string{"key": key, "kind": kind, "text": text})
		}
	}
	expiry := dict(row["expiry"])
	add(expiry["state"] == "active", "expiry", "warning", str(expiry["label"]))
	add(expiry["state"] == "expired", "expired", "warning", "Expired")
	add(truthy(row["lan_only"]), "lan", "neutral", "LAN only")
	add(truthy(row["other_dns"]), "other_dns", "warning", "Other DNS")
	add(truthy(row["is_new"]), "new", "success", "New")
	return out
}

// addSpark is the small chart of the last 24 hours: in percent of the busiest one, and as bars 24 high.
func addSpark(row map[string]any, hours map[int64]int64, hour0 int64, bars bool) {
	most := int64(0)
	for _, used := range hours {
		most = max(most, used)
	}
	spark, drawn := make([]float64, 24), []map[string]any{}
	for i := range spark {
		hour := hour0 + int64(i)*3600
		part, height := float64(hours[hour])/float64(max(1, most)), 0.0
		spark[i] = round(100*part, 10)
		if hours[hour] != 0 {
			height = max(1, round(24*part, 100)) // to be seen at all
		}
		if bars {
			drawn = append(drawn, map[string]any{
				"x": i * 4, "y": round(24-height, 100), "h": height, "tip": time.Unix(hour, 0).Format("15:04") + " · " + humanBytes(hours[hour]),
			})
		}
	}
	row["spark"], row["spark_peak_h"], row["spark_bars"] = spark, humanBytes(most), drawn
}

func round(v, to float64) float64 { return math.Round(v*to) / to }

// gaps is how often a device came back today, and the longest time it was away.
func gaps(events []history.Event, online bool, now int64) (reconnects int, longest int64) {
	away := int64(0) // since when
	for _, e := range events {
		if e.Type == "client_offline" {
			away = e.TS
			continue
		}
		reconnects++
		if away != 0 {
			longest = max(longest, e.TS-away)
		}
		away = 0
	}
	if away != 0 && !online {
		longest = max(longest, now-away)
	}
	return reconnects, longest
}
