package history

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
)

// Every minute one sample of each device is kept, and added to its hour and its day. WireGuard's counters start at
// zero when the interface comes up, so a lower number counts from zero. Samples stay 7 days, hours 90 days, days
// and events 2 years.
const (
	keepSamples = 7 * 86400
	keepHours   = 90 * 86400
	keepDays    = 730 * 86400
	eventBatch  = 2000 // of old events per run
)

// Versions up to 4.2 wrote steps 2 and 3, so the next one has to be the fourth.
const schema = `
CREATE TABLE IF NOT EXISTS samples (
  ts INTEGER NOT NULL, client TEXT NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL,
  handshake INTEGER NOT NULL, online INTEGER NOT NULL, PRIMARY KEY (ts, client));
CREATE TABLE IF NOT EXISTS iface_samples (ts INTEGER PRIMARY KEY, up INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS hourly (
  client TEXT NOT NULL, hour INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL,
  PRIMARY KEY (client, hour));
CREATE TABLE IF NOT EXISTS daily (
  client TEXT NOT NULL, day INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL,
  PRIMARY KEY (client, day));
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, type TEXT NOT NULL,
  client TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT);
CREATE INDEX IF NOT EXISTS idx_samples_client_ts ON samples (client, ts);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS idx_hourly_hour ON hourly (hour);
CREATE INDEX IF NOT EXISTS idx_daily_day ON daily (day);`

// Event is something that happened to a device or to the VPN.
type Event struct {
	TS     int64  `json:"ts"`
	Type   string `json:"type"`
	Client any    `json:"client"` // nil: the VPN itself
	Detail string `json:"detail"`
}

func (s *Store) change(do func(tx *sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := open(s.path)
	if err != nil {
		return err
	}
	defer d.Close()
	return inTx(d, do)
}

// Add writes one event about a device.
func (s *Store) Add(now int64, kind, client, detail string) error {
	return s.change(func(tx *sql.Tx) error { return add(tx, Event{now, kind, client, detail}) })
}

func add(tx *sql.Tx, e Event) error {
	_, err := tx.Exec("INSERT INTO events (ts, type, client, detail) VALUES (?,?,?,?)", e.TS, e.Type, e.Client, e.Detail)
	return err
}

type seen struct {
	Online  bool `json:"online"`
	Enabled bool `json:"enabled"`
}

type peer struct {
	PubKey            string
	Handshake, RX, TX int64
}

// snapshot is what the root helper says of the VPN now, as far as it is kept.
type snapshot struct {
	Interface struct{ Up bool }
	Clients   []struct {
		Name, PubKey string
		Enabled      bool
	}
	Peers []peer
}

// Collect keeps one snapshot of the root helper and returns what changed since the last. since is when the
// interface came up, 0 when unknown; a device is online for onlineSecs after its last handshake.
func (s *Store) Collect(snap map[string]any, since, now, onlineSecs int64) ([]Event, error) {
	var is snapshot
	text, err := json.Marshal(snap)
	if err == nil {
		err = json.Unmarshal(text, &is)
	}
	if err != nil {
		return nil, err
	}
	c := collector{now: now, events: []Event{}}
	err = s.change(func(tx *sql.Tx) error {
		c.tx = tx
		c.run(is, since, onlineSecs)
		return c.err
	})
	return c.events, err
}

// collector stops at the first error, so that its steps read without a check after each.
type collector struct {
	tx     *sql.Tx
	now    int64
	events []Event
	err    error
}

func (c *collector) exec(query string, args ...any) {
	if c.err == nil {
		_, c.err = c.tx.Exec(query, args...)
	}
}

func (c *collector) get(key string) (string, bool) {
	var v sql.NullString
	if c.err != nil || c.tx.QueryRow("SELECT value FROM kv WHERE key=?", key).Scan(&v) != nil {
		return "", false
	}
	return v.String, v.Valid
}

func (c *collector) set(key, value string) {
	c.exec("INSERT INTO kv VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value)
}

func (c *collector) emit(kind string, client any, detail string) {
	e := Event{c.now, kind, client, detail}
	c.events = append(c.events, e)
	if c.err == nil {
		c.err = add(c.tx, e)
	}
}

// grown is the traffic since the last sample; the first one only says where to count from.
func (c *collector) grown(key string, now int64) int64 {
	text, known := c.get(key)
	c.set(key, strconv.FormatInt(now, 10))
	before, err := strconv.ParseInt(text, 10, 64)
	switch {
	case !known || err != nil:
		return 0
	case now >= before:
		return now - before
	}
	return now
}

func (c *collector) run(snap snapshot, since, onlineSecs int64) {
	up, peers := snap.Interface.Up, map[string]peer{}
	for _, p := range snap.Peers {
		peers[p.PubKey] = p
	}
	var before map[string]seen // nil on the first run: nothing changed yet
	text, _ := c.get("clients")
	_ = json.Unmarshal([]byte(text), &before)
	if was, ok := c.get("iface_up"); ok && was == "1" && !up {
		c.emit("tunnel_down", nil, "WireGuard interface went down")
	} else if ok && was == "0" && up {
		c.emit("tunnel_up", nil, "WireGuard interface came back up")
	}
	if was, ok := c.get("iface_since"); ok && since != 0 && was != strconv.FormatInt(since, 10) {
		c.emit("server_restarted", nil, fmt.Sprintf("WireGuard restarted (up since %d)", since))
	}

	current := map[string]seen{}
	for _, d := range snap.Clients {
		name, p := d.Name, peers[d.PubKey]
		is := seen{Enabled: d.Enabled, Online: d.Enabled && p.Handshake != 0 && c.now-p.Handshake < onlineSecs}
		current[name] = is
		moreRX, moreTX := c.grown("rx:"+name, p.RX), c.grown("tx:"+name, p.TX)
		c.exec("INSERT OR REPLACE INTO samples VALUES (?,?,?,?,?,?)", c.now, name, p.RX, p.TX, p.Handshake, is.Online)
		if moreRX != 0 || moreTX != 0 {
			for _, t := range []struct {
				table, column string
				secs          int64
			}{{"hourly", "hour", 3600}, {"daily", "day", 86400}} {
				c.exec("INSERT INTO "+t.table+" VALUES (?,?,?,?) ON CONFLICT(client,"+t.column+") DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx",
					name, c.now-c.now%t.secs, moreRX, moreTX)
			}
		}
		if before != nil {
			c.compare(name, before, is, onlineSecs)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(before)) {
		if _, still := current[name]; !still {
			c.emit("client_removed", name, "Client removed")
		}
	}
	c.exec("INSERT OR REPLACE INTO iface_samples VALUES (?,?)", c.now, up)
	c.set("iface_up", map[bool]string{true: "1", false: "0"}[up])
	if since != 0 {
		c.set("iface_since", strconv.FormatInt(since, 10))
	}
	saved, _ := json.Marshal(current)
	c.set("clients", string(saved))

	c.exec("DELETE FROM samples WHERE ts < ?", c.now-keepSamples)
	c.exec("DELETE FROM iface_samples WHERE ts < ?", c.now-keepSamples)
	c.exec("DELETE FROM hourly WHERE hour < ?", HourFloor(c.now-keepHours))
	c.exec("DELETE FROM daily WHERE day < ?", c.now-keepDays-c.now%86400)
	c.exec("DELETE FROM events WHERE id IN (SELECT id FROM events WHERE ts < ? ORDER BY ts, id LIMIT ?)", c.now-keepDays, eventBatch)
}

func (c *collector) compare(name string, before map[string]seen, is seen, onlineSecs int64) {
	was, known := before[name]
	if !known {
		c.emit("client_added", name, "Client added")
		return
	}
	if was.Enabled != is.Enabled {
		word := map[bool]string{true: "enabled", false: "disabled"}[is.Enabled]
		c.emit("client_"+word, name, "Client "+word)
	}
	if was.Online && !is.Online && is.Enabled {
		c.emit("client_offline", name, fmt.Sprintf("Client went offline (no handshake for %d s)", onlineSecs))
	} else if !was.Online && is.Online {
		c.emit("client_online", name, "Client came online")
	}
}
