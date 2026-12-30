package core

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/jsonstate"
)

var typeLabels = map[string]string{
	"phone": "Phone", "tablet": "Tablet", "laptop": "Laptop", "desktop": "Desktop", "server": "Server", "router": "Router", "tv": "TV", "other": "Other",
}

// typeHints are parts of a name that give a device away: the first that fits counts.
var typeHints = [][]string{
	{"tablet", "ipad", "tablet", "galaxy-tab", "tab-"},
	{"phone", "iphone", "samsung", "pixel", "android", "oneplus", "huawei", "phone"},
	{"router", "router", "openwrt", "pfsense", "unifi", "gateway"},
	{"server", "pve", "proxmox", "storage", "ubuntu", "nas", "server", "debian", "truenas"},
	{"laptop", "lenovo", "mac", "macbook", "thinkpad", "laptop", "notebook"},
	{"desktop", "desktop", "thinkcentre", "windows", "pc-", "-pc"},
	{"tv", "tv", "television", "roku", "appletv", "chromecast"},
}

func guessType(name string) string {
	name = strings.ToLower(name)
	for _, hints := range typeHints {
		if slices.ContainsFunc(hints[1:], func(h string) bool { return strings.Contains(name, h) }) {
			return hints[0]
		}
	}
	return "other"
}

// expiryOf says when a device ends, or that it has: it was switched off then.
func expiryOf(entry map[string]any, now int64) map[string]any {
	at, ended := asInt64(entry["expires_at"]), asInt64(entry["expired_at"])
	out := map[string]any{"state": "none", "expires_at": at, "expired_at": ended, "label": "", "left_secs": int64(0)}
	left := at - now
	switch {
	case at == 0 && ended == 0:
	case ended != 0 || left <= 0:
		when := cmp.Or(at, ended)
		out["state"], out["expired_at"], out["when"], out["label"] = "expired", cmp.Or(ended, when), when, "Expired on "+absTime(when)
	default:
		words := plural((left+86399)/86400, "day")
		if left < 3600 {
			words = plural(min(59, (left+59)/60), "minute")
		} else if left < 86400 {
			words = plural(min(23, (left+3599)/3600), "hour")
		}
		out["state"], out["when"], out["left_secs"], out["label"] = "active", at, left, fmt.Sprintf("Temporary · %s left", words)
	}
	return out
}

// Meta is what OpsDesk knows of each device besides its keys, in clients.json.
type Meta struct {
	path   string
	helper helper.Client
	lock   jsonstate.SharedLock

	adding  sync.Mutex // a name goes from one device to the next only when what is known of the first is gone
	telling sync.Mutex // the root helper is told about all devices by one at a time, so that the newest rules win

	mu         sync.Mutex
	unreadable map[string]bool // profiles that are not tried again at every poll
}

func NewMeta(path string, hc helper.Client) *Meta {
	return &Meta{path: path, helper: hc, lock: jsonstate.SharedLock{Path: path + ".lock"}, unreadable: map[string]bool{}}
}

type metaFile struct {
	Version int                       `json:"version"`
	Clients map[string]map[string]any `json:"clients"`
	Places  map[string]string         `json:"places"` // names for the public addresses that devices connect from
}

// change hands over the file, and saves it when that says so.
func (m *Meta) change(do func(f metaFile) (save bool)) error {
	return m.lock.With(func() error {
		f := metaFile{Clients: map[string]map[string]any{}, Places: map[string]string{}}
		_, _ = jsonstate.ReadJSON(m.path, &f) // it logs what is wrong
		if f.Version = 1; !do(f) {
			return nil
		}
		return jsonstate.WriteJSON(m.path, f)
	})
}

// Load is what is saved about every device, by name.
func (m *Meta) Load() (devices map[string]map[string]any) {
	_ = m.change(func(f metaFile) bool { devices = f.Clients; return false })
	return devices
}

// Set changes what is saved about one device.
func (m *Meta) Set(name string, change func(e map[string]any)) error {
	return m.change(func(f metaFile) bool {
		e := f.Clients[name]
		if e == nil {
			e = map[string]any{}
			f.Clients[name] = e
		}
		change(e)
		e["updated"] = time.Now().Unix()
		return true
	})
}

// SetTunnel keeps which traffic a device sends here. Best effort: the device itself decides.
func (m *Meta) SetTunnel(name, tunnel, source, pubkey string) {
	_ = m.Set(name, func(e map[string]any) {
		e["tunnel"], e["source"], e["pubkey"] = tunnel, source, shown(pubkey, str(e["pubkey"]))
	})
}

// Added begins with a new device, and what is noted about it from the start. Whatever is still there is of one that had its name.
func (m *Meta) Added(name, tunnel, pubkey string, note map[string]any) error {
	return m.change(func(f metaFile) bool {
		e := map[string]any{"tunnel": tunnel, "source": "added", "pubkey": pubkey, "updated": time.Now().Unix()}
		maps.Copy(e, note)
		f.Clients[name] = e
		return true
	})
}

// HasApp notes that an app which connects to an exit node by itself uses this key.
func (m *Meta) HasApp(name, pubkey string) {
	if pubkey != "" && !m.hasApp(name, pubkey) {
		_ = m.Set(name, func(e map[string]any) { e["app"] = pubkey })
	}
}

func (m *Meta) hasApp(name, pubkey string) bool {
	return pubkey != "" && str(m.Load()[name]["app"]) == pubkey
}

// Forget drops a device that was removed.
func (m *Meta) Forget(name string) {
	_ = m.change(func(f metaFile) bool { delete(f.Clients, name); return true })
}

// Devices is what is known of the devices in a snapshot, with the kind and the tunnel of a new one guessed from its name and its
// profile. What is known of devices that are gone is dropped, but nothing that was noted since the snapshot was asked for: it can take a while until that
// gets here, and a device that was added meanwhile would lose its person. ask: whether to read profiles.
func (m *Meta) Devices(ctx context.Context, snap map[string]any, ask bool) (known map[string]map[string]any, places map[string]string) {
	clients, tunnels := rows(snap["clients"]), map[string]string{}
	asked, _ := snap[askedAt].(time.Time)
	since := func(e map[string]any) bool { return e != nil && asInt64(e["updated"]) >= asked.Unix() }
	if ask {
		tunnels = m.readTunnels(ctx, clients)
	}
	_ = m.change(func(f metaFile) (changed bool) {
		known, places = map[string]map[string]any{}, f.Places
		for _, c := range clients {
			name, key, was := str(c["name"]), str(c["pubkey"]), str(c["was"])
			e := f.Clients[name]
			if same, _ := follow(e, key, was); same || !since(e) {
				more := false
				e, more = settled(e, name, key, was, tunnels[name])
				changed = changed || more
			}
			known[name] = e
		}
		all := len(f.Clients)
		maps.DeleteFunc(f.Clients, func(name string, e map[string]any) bool { return known[name] == nil && !since(e) })
		changed = changed || len(f.Clients) < all
		maps.Copy(f.Clients, known)
		return changed
	})
	return known, places
}

// follow is whether a device is still the one that this is saved about. With the same key it is. It can have got another one, and the root helper, which
// changes them, says which it had before: nothing that a device or its person says counts for this, because switching a person off has to reach their devices.
// newer is that what is saved is from before the change.
func follow(e map[string]any, key, was string) (same, newer bool) {
	had := str(e["pubkey"])
	if had == "" || key == "" || had == key {
		return true, false
	}
	if slices.Contains(strings.Fields(was), had) || str(e["next_pubkey"]) == key { // that is how a version before 4.16 noted what it was about to do
		return true, true
	}
	return slices.Contains(strings.Fields(str(e["was"])), key), false // the other way round: what is listed is from before the change
}

// settled adds what was still missing about a device.
func settled(e map[string]any, name, key, was, tunnel string) (_ map[string]any, changed bool) {
	same, newer := follow(e, key, was)
	if e == nil || tunnel != "" && !same { // another device had this name
		e = map[string]any{}
	}
	if newer {
		if app := str(e["app"]); app != "" && app == str(e["pubkey"]) { // it connects to an exit node by itself, also with this one
			e["app"] = key
		}
		e["pubkey"], e["was"], changed = key, was, true
	}
	if e["next_pubkey"] != nil {
		delete(e, "next_pubkey")
		changed = true
	}
	now := time.Now().Unix()
	if tunnel != "" {
		e["tunnel"], e["source"], e["updated"], changed = tunnel, "guessed", now, true
	}
	if str(e["type"]) == "" {
		e["type"], e["type_source"], e["updated"], changed = guessType(name), "guessed", now, true
	}
	if str(e["pubkey"]) == "" {
		e["pubkey"], changed = key, true
	}
	return e, changed
}

// readTunnels says of the devices whose tunnel is not known which traffic their profile sends here.
func (m *Meta) readTunnels(ctx context.Context, clients []map[string]any) map[string]string {
	out, known, split := map[string]string{}, m.Load(), ""
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range clients {
		name := str(c["name"])
		e := known[name]
		same, _ := follow(e, str(c["pubkey"]), str(c["was"]))
		if m.unreadable[name] || str(e["tunnel"]) != "" && same {
			continue
		}
		if split == "" {
			var info map[string]any
			if m.helper.JSON(ctx, &info, "info") != nil {
				return out
			}
			split = "allowedips=" + squeezed(str(info["split_allowed"]))
		}
		conf, err := m.helper.Call(ctx, []string{"conf", name}, nil)
		if err != nil {
			m.unreadable[name] = true
			continue
		}
		out[name] = "full"
		for line := range strings.Lines(string(conf)) {
			if squeezed(line) == split {
				out[name] = "split"
			}
		}
	}
	return out
}

func squeezed(line string) string { return strings.ToLower(strings.Join(strings.Fields(line), "")) }
