package core

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/clientmeta"
	"github.com/mrzta/opsdesk/internal/connectfrom"
	"github.com/mrzta/opsdesk/internal/dnsbypass"
	"github.com/mrzta/opsdesk/internal/formatting"
	"github.com/mrzta/opsdesk/internal/history"
)

const onlineSecs = 180

var clientNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$`)

var validDeviceTypes = map[string]bool{
	"phone": true, "tablet": true, "laptop": true, "desktop": true,
	"server": true, "router": true, "tv": true, "other": true,
}

// ValidClientName matches opsdesk/core/clients.py:valid_name.
func ValidClientName(name string) bool {
	if name == "" || name == "server" || !clientNameRe.MatchString(name) {
		return false
	}
	allDigits := true
	for i := 0; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			allDigits = false
			break
		}
	}
	return !allDigits
}

// ListClientsInput matches opsdesk/core/clients.py:ListClientsInput.
type ListClientsInput struct {
	WithSpark *bool    `json:"with_spark"`
	Now       *float64 `json:"now"`
}

// RegisterClients registers clients.list matching opsdesk/core/clients.py.
func RegisterClients(r *Registry) {
	r.Register(Spec{
		ID:      "clients.list",
		Area:    "clients",
		Mode:    ModeRead,
		Summary: "List all VPN clients with live status, metadata, traffic, and interface uptime.",
		Inputs: []FieldDesc{
			{Name: "with_spark", Type: "bool", Required: false, Default: true},
			{Name: "now", Type: "float | None", Required: false, Default: nil},
		},
		Outputs: []OutputDesc{
			{Name: "clients", Type: "list[dict[str, Any]]"},
			{Name: "time", Type: "int"},
			{Name: "interface_since", Type: "int"},
			{Name: "interface_since_ago", Type: "str"},
			{Name: "interface_since_abs", Type: "str"},
		},
		Errors: []string{"helper_failed"},
		Handler: func(ctx context.Context, op OpContext, raw json.RawMessage) (any, error) {
			var inp ListClientsInput
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &inp); err != nil {
					return nil, &OpError{Code: "invalid_input", Message: err.Error(), Status: 400}
				}
			}
			withSpark := true
			if inp.WithSpark != nil {
				withSpark = *inp.WithSpark
			}
			return ListClients(ctx, op, withSpark, inp.Now)
		},
	})
}

func asInt64(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	default:
		return 0
	}
}

// pyFloat marshals whole numbers with a trailing ".0" (e.g. 0.0, 100.0, 24.0)
// to match Python's json.dumps output for float fields.
type pyFloat float64

func (f pyFloat) MarshalJSON() ([]byte, error) {
	v := float64(f)
	if math.Trunc(v) == v && !math.IsInf(v, 0) && !math.IsNaN(v) {
		return []byte(strconv.FormatFloat(v, 'f', 1, 64)), nil
	}
	return []byte(strconv.FormatFloat(v, 'g', -1, 64)), nil
}

func roundTo(v float64, places int) float64 {
	pow := math.Pow(10, float64(places))
	return math.Round(v*pow) / pow
}

func eventQuality(events []history.EventRow, online bool, nowF float64) (int, int64) {
	reconnects := 0
	var lastOff int64
	hasOff := false
	var longest int64
	for _, e := range events {
		if e.Type == "client_online" {
			reconnects++
			if hasOff {
				if d := e.TS - lastOff; d > longest {
					longest = d
				}
				hasOff = false
			}
		} else if e.Type == "client_offline" {
			lastOff = e.TS
			hasOff = true
		}
	}
	if hasOff && !online {
		if d := int64(nowF) - lastOff; d > longest {
			longest = d
		}
	}
	return reconnects, longest
}

// clientRows is every device with its live status, traffic and details.
func clientRows(ctx context.Context, op OpContext, withSpark bool, nowF float64) ([]map[string]any, error) {
	var snap map[string]any
	if op.Snapshot != nil {
		var err error
		snap, err = op.Snapshot(ctx)
		if err != nil {
			return nil, &OpError{Code: "helper_failed", Message: err.Error(), Status: 502}
		}
	} else if op.Helper != nil {
		if err := op.Helper.JSON(ctx, &snap, "snapshot"); err != nil {
			return nil, &OpError{Code: "helper_failed", Message: err.Error(), Status: 502}
		}
	} else {
		return nil, &OpError{Code: "helper_failed", Message: "helper not configured", Status: 502}
	}

	hist := op.History
	if hist == nil && op.Config.HistoryDB != "" {
		hist = history.New(op.Config.HistoryDB)
	}

	seen := map[string]int64{}
	day := map[string]history.Traffic{}
	month := map[string]history.Traffic{}
	hourly := map[string]map[int64]int64{}
	var hour0 int64
	lastOff := map[string]int64{}
	onlineStarts := map[string]int64{}
	eventsByClient := map[string][]history.EventRow{}
	fallbackRates := map[string]history.Rate{}

	if hist != nil {
		if s, err := hist.LastSeen(); err == nil {
			seen = s
		}
		dayStart, dayEnd := history.DayBounds(int64(nowF))
		monthStart, monthEnd := history.MonthBounds(int64(nowF))
		if d, err := hist.TrafficBetween(dayStart, dayEnd); err == nil {
			day = d
		}
		if m, err := hist.TrafficBetween(monthStart, monthEnd); err == nil {
			month = m
		}
		hour0 = history.HourFloor(int64(nowF)) - 23*3600
		if h, err := hist.HourlyByClient(hour0); err == nil {
			hourly = h
		}
		if lo, err := hist.LastOffline(int64(nowF) - 7*86400); err == nil {
			lastOff = lo
		}
		if osMap, err := hist.OnlineStarts(int64(nowF) - 7*86400); err == nil {
			onlineStarts = osMap
		}
		if evs, err := hist.EventRows(dayStart); err == nil {
			for _, ev := range evs {
				eventsByClient[ev.Client] = append(eventsByClient[ev.Client], ev)
			}
		}
		if fr, err := hist.RecentRates(int64(nowF) - 150); err == nil {
			fallbackRates = fr
		}
	}

	rawClients, _ := snap["clients"].([]any)

	// Load & backfill clients.json via clientmeta.Store.TunnelsFor (matches Python).
	places := map[string]string{}
	entries := map[string]map[string]any{}
	if op.Config.State != "" {
		refs := make([]clientmeta.ClientRef, 0, len(rawClients))
		for _, item := range rawClients {
			if c, ok := item.(map[string]any); ok {
				n, _ := c["name"].(string)
				pk, _ := c["pubkey"].(string)
				refs = append(refs, clientmeta.ClientRef{Name: n, PubKey: pk})
			}
		}
		cmStore := op.Meta
		if cmStore == nil {
			cmStore = clientmeta.NewStore(filepath.Join(op.Config.State, "clients.json"), op.Helper)
		}
		entries, places = cmStore.TunnelsFor(ctx, refs, len(refs) <= 50)
	}

	dnsByName := dnsbypass.ByName(op.dnsBypass(ctx))

	// Peers map keyed by pubkey.
	rawPeers, _ := snap["peers"].([]any)
	peersByKey := map[string]map[string]any{}
	samples := make([]PeerSample, 0, len(rawPeers))
	for _, item := range rawPeers {
		if p, ok := item.(map[string]any); ok {
			pk, _ := p["pubkey"].(string)
			peersByKey[pk] = p
			samples = append(samples, PeerSample{
				PubKey: pk,
				RX:     asInt64(p["rx"]),
				TX:     asInt64(p["tx"]),
			})
		}
	}

	liveRates := map[string]PeerRate{}
	if op.Rates != nil {
		liveRates = op.Rates.Update(samples, float64(time.Now().UnixNano())/1e9)
	}

	hourLabels := make([]string, 24)
	if hour0 != 0 {
		for i := 0; i < 24; i++ {
			hourLabels[i] = time.Unix(hour0+int64(i)*3600, 0).Local().Format("15:04")
		}
	}

	out := make([]map[string]any, 0, len(rawClients))
	for _, item := range rawClients {
		c, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := c["name"].(string)
		ip, _ := c["ip"].(string)
		ip6, _ := c["ip6"].(string)
		enabled, _ := c["enabled"].(bool)
		pubkey, _ := c["pubkey"].(string)
		createdTS := asInt64(c["created"])

		p := peersByKey[pubkey]
		var hs int64
		endpoint := ""
		var rxBytes, txBytes int64
		rxStr, txStr := "-", "-"
		if p != nil {
			hs = asInt64(p["handshake"])
			if ep, _ := p["endpoint"].(string); ep != "" && ep != "(none)" {
				endpoint = ep
			}
			rxBytes = asInt64(p["rx"])
			txBytes = asInt64(p["tx"])
			rxStr = formatting.HumanBytes(float64(rxBytes))
			txStr = formatting.HumanBytes(float64(txBytes))
		}
		last := hs
		if seen[name] > last {
			last = seen[name]
		}
		online := p != nil && hs != 0 && nowF-float64(hs) < onlineSecs && enabled

		hsAgo := "never"
		if last != 0 {
			hsAgo = formatting.Ago(last, int64(nowF))
		}
		hsAbs := formatting.AbsTime(last)
		createdStr := time.Unix(createdTS, 0).Local().Format("2006-01-02 15:04 MST")

		entry := entries[name]
		displayName := name
		if dn, ok := entry["display_name"].(string); ok && dn != "" {
			displayName = dn
		}
		tunnel, _ := entry["tunnel"].(string)
		kind, _ := entry["type"].(string)
		if !validDeviceTypes[kind] {
			kind = "other"
		}
		typeLabel := clientmeta.TypeLabels[kind]
		if typeLabel == "" {
			typeLabel = "Other"
		}
		typeSrc, _ := entry["type_source"].(string)
		if typeSrc == "" {
			typeSrc = "guessed"
		}
		note, _ := entry["note"].(string)
		owner, _ := entry["owner"].(string)

		exp := clientmeta.ExpiryStatus(asInt64(entry["expires_at"]), asInt64(entry["expired_at"]), int64(nowF))
		dnsCls := dnsbypass.ClassifyDNS(dnsByName[name], entry)
		fromHost := connectfrom.EndpointHost(endpoint)
		fromPlace := ""
		if fromHost != "" {
			fromPlace = places[fromHost]
		}
		fromDisplay := fromPlace
		if fromDisplay == "" {
			fromDisplay = fromHost
		}
		lanOnly := tunnel == "split"
		otherDNS := dnsCls.DNSState == "other"
		isNew := createdTS != 0 && nowF-float64(createdTS) >= -300 && nowF-float64(createdTS) < 86400
		keyAgeDays := int64(0)
		keyAgeText := "key age unknown"
		if createdTS != 0 {
			if d := int64((nowF - float64(createdTS)) / 86400); d > 0 {
				keyAgeDays = d
			}
			if keyAgeDays == 0 {
				keyAgeText = "key new today"
			} else if keyAgeDays == 1 {
				keyAgeText = "key 1 day old"
			} else {
				keyAgeText = fmt.Sprintf("key %d days old", keyAgeDays)
			}
		}

		row := map[string]any{
			"name":          name,
			"ip":            ip,
			"ip6":           ip6,
			"enabled":       enabled,
			"online":        online,
			"handshake":     hs,
			"last_seen":     last,
			"handshake_ago": hsAgo,
			"handshake_abs": hsAbs,
			"seen_ago":      hsAgo,
			"seen_abs":      hsAbs,
			"endpoint":      endpoint,
			"rx":            rxStr,
			"tx":            txStr,
			"rx_bytes":      rxBytes,
			"tx_bytes":      txBytes,
			"created_ts":    createdTS,
			"created":       createdStr,
			"display":       displayName,
			"tunnel":        tunnel,
			"type":          kind,
			"type_label":    typeLabel,
			"type_guessed":  typeSrc != "set",
			"note":          note,
			"owner":         owner,
			"expiry":        exp,
			"dns_state":     dnsCls.DNSState,
			"dns_label":     dnsCls.DNSLabel,
			"dns_config":    dnsCls.DNSConfig,
			"from_host":     fromHost,
			"from_place":    fromPlace,
			"from_display":  fromDisplay,
			"lan_only":      lanOnly,
			"other_dns":     otherDNS,
			"is_new":        isNew,
			"key_age_days":  keyAgeDays,
			"key_age_text":  keyAgeText,
		}

		var state, stateText string
		switch {
		case !enabled:
			state, stateText = "disabled", "Disabled"
		case online:
			state = "online"
			since, ok := onlineStarts[name]
			if !ok {
				if lo := lastOff[name]; lo != 0 {
					since = lo + 60
				} else {
					since = int64(nowF)
				}
			}
			if since > int64(nowF) {
				since = int64(nowF)
			}
			row["online_since"] = since
			stateText = "Online · " + formatting.DurationWords(int64(nowF)-since)
		case last != 0:
			state, stateText = "offline", "Seen "+hsAgo
		default:
			state, stateText = "never", "Never connected"
		}
		row["state"] = state
		row["state_text"] = stateText

		badges := []map[string]string{}
		expState, _ := exp["state"].(string)
		if expState == "active" {
			lbl, _ := exp["label"].(string)
			badges = append(badges, map[string]string{"key": "expiry", "kind": "warning", "text": lbl})
		} else if expState == "expired" {
			badges = append(badges, map[string]string{"key": "expired", "kind": "warning", "text": "Expired"})
		}
		if lanOnly {
			badges = append(badges, map[string]string{"key": "lan", "kind": "neutral", "text": "LAN only"})
		}
		if otherDNS {
			badges = append(badges, map[string]string{"key": "other_dns", "kind": "warning", "text": "Other DNS"})
		}
		if isNew {
			badges = append(badges, map[string]string{"key": "new", "kind": "success", "text": "New"})
		}
		row["badges"] = badges

		trx, ttx := day[name].RX, day[name].TX
		mrx, mtx := month[name].RX, month[name].TX
		row["today_rx"] = trx
		row["today_tx"] = ttx
		row["month_rx"] = mrx
		row["month_tx"] = mtx
		row["today"] = trx + ttx
		row["month"] = mrx + mtx
		row["today_down_h"] = formatting.HumanBytes(float64(ttx))
		row["today_up_h"] = formatting.HumanBytes(float64(trx))
		row["month_down_h"] = formatting.HumanBytes(float64(mtx))
		row["month_up_h"] = formatting.HumanBytes(float64(mrx))
		row["today_h"] = formatting.HumanBytes(float64(trx + ttx))
		row["month_h"] = formatting.HumanBytes(float64(mrx + mtx))

		vals := make([]int64, 24)
		var maxVal int64
		if hour0 != 0 {
			cmap := hourly[name]
			for i := 0; i < 24; i++ {
				v := cmap[hour0+int64(i)*3600]
				vals[i] = v
				if v > maxVal {
					maxVal = v
				}
			}
		}
		peak := maxVal
		if peak == 0 {
			peak = 1
		}
		spark := make([]pyFloat, 24)
		for i, v := range vals {
			spark[i] = pyFloat(roundTo(100.0*float64(v)/float64(peak), 1))
		}
		row["spark"] = spark
		row["spark_peak_h"] = formatting.HumanBytes(float64(maxVal))
		sparkBars := []map[string]any{}
		if withSpark {
			for i, v := range vals {
				h := roundTo(100.0*float64(v)/float64(peak)*0.24, 2)
				var hJSON, yJSON any
				if v != 0 && h < 1 {
					// Match Python: max(1, round(...)) returns int 1, so 24 - 1 is int 23.
					hJSON = int64(1)
					yJSON = int64(23)
				} else {
					hJSON = pyFloat(h)
					yJSON = pyFloat(roundTo(24-h, 2))
				}
				sparkBars = append(sparkBars, map[string]any{
					"x":   i * 4,
					"y":   yJSON,
					"h":   hJSON,
					"tip": hourLabels[i] + " · " + formatting.HumanBytes(float64(v)),
				})
			}
		}
		row["spark_bars"] = sparkBars

		var up, down float64
		if online {
			if lr, ok := liveRates[pubkey]; ok {
				up, down = lr.RXBps, lr.TXBps
			} else if fr, ok := fallbackRates[name]; ok {
				up, down = fr.RX, fr.TX
			}
		}
		row["rate_up"] = pyFloat(up)
		row["rate_down"] = pyFloat(down)
		row["rate_bps"] = pyFloat(up + down)
		row["rate_up_h"] = formatting.RateUnits(up)
		row["rate_down_h"] = formatting.RateUnits(down)
		row["rate_h"] = formatting.RateUnits(up + down)

		reconnects, longestGap := eventQuality(eventsByClient[name], online, nowF)
		row["reconnects_today"] = reconnects
		row["longest_gap"] = longestGap
		if longestGap != 0 {
			row["longest_gap_h"] = formatting.DurationWords(longestGap)
		} else {
			row["longest_gap_h"] = "—"
		}
		row["last_handshake_ago"] = hsAgo
		if last != 0 {
			d := int64(nowF) - last
			if d < 0 {
				d = 0
			}
			row["handshake_secs"] = d
		} else {
			row["handshake_secs"] = ""
		}
		leftSecs := asInt64(exp["left_secs"])
		row["expiring"] = expState == "active" && leftSecs <= 3*86400
		row["never_stale"] = enabled && last == 0 && createdTS != 0 && nowF-float64(createdTS) > 7*86400
		row["old_key"] = createdTS != 0 && nowF-float64(createdTS) > 180*86400 && enabled
		row["reconnecting"] = enabled && reconnects >= 4
		row["expired_disabled"] = !enabled && expState == "expired"

		// 4.1.1 this_device: true when the caller IP matches this device's VPN IP.
		caller := strings.TrimSpace(op.CallerIP)
		row["this_device"] = caller != "" && (caller == ip || (ip6 != "" && caller == ip6))

		out = append(out, row)
	}

	return out, nil
}

// ListClients is clients.list.
func ListClients(ctx context.Context, op OpContext, withSpark bool, nowOverride *float64) (map[string]any, error) {
	nowF := op.nowSecs()
	if nowOverride != nil {
		nowF = *nowOverride
	}
	out, err := clientRows(ctx, op, withSpark, nowF)
	if err != nil {
		return nil, err
	}
	var since int64
	if op.InterfaceSince != nil {
		since = op.InterfaceSince(ctx)
	} else if op.Helper != nil {
		var st map[string]any
		if err := op.Helper.JSON(ctx, &st, "status"); err == nil {
			since = asInt64(st["since"])
		}
	}
	sinceAgo := ""
	if since != 0 {
		sinceAgo = formatting.Ago(since, int64(nowF))
	}
	return map[string]any{
		"clients":             out,
		"time":                int64(nowF),
		"interface_since":     since,
		"interface_since_ago": sinceAgo,
		"interface_since_abs": formatting.AbsTime(since),
	}, nil
}
