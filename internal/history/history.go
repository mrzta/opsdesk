// Package history keeps the traffic and the events of every device in history.db. A missing or damaged file
// never stops a page: it only shows less.
package history

import (
	"database/sql"
	"log"
	"sync"
	"time"

	_ "modernc.org/sqlite" // the driver
)

// Traffic is in bytes, seen from the server: RX is what the device sent.
type Traffic struct{ RX, TX int64 }

// Rate is in bytes a second.
type Rate struct{ RX, TX float64 }

// Store is the file.
type Store struct {
	path string
	mu   sync.Mutex // of writers
}

func New(path string) *Store { return &Store{path: path} }

// HourFloor is the start of the hour.
func HourFloor(ts int64) int64 { return ts - ts%3600 }

// DayBounds is when the day of now begins and ends, here.
func DayBounds(now int64) (start, end int64) {
	y, m, d := time.Unix(now, 0).Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.Local).Unix(), time.Date(y, m, d+1, 0, 0, 0, 0, time.Local).Unix()
}

// MonthBounds is the same for its month.
func MonthBounds(now int64) (start, end int64) {
	y, m, _ := time.Unix(now, 0).Date()
	return time.Date(y, m, 1, 0, 0, 0, 0, time.Local).Unix(), time.Date(y, m+1, 1, 0, 0, 0, 0, time.Local).Unix()
}

// each hands over the rows of a query one by one: a device and what is asked about it.
func (s *Store) each(row func(client string), columns []any, query string, args ...any) {
	d, err := sql.Open("sqlite", "file:"+s.path+"?mode=ro&_pragma=busy_timeout(2000)")
	if err != nil {
		return
	}
	defer d.Close()
	found, err := d.Query(query, args...)
	if err != nil {
		return
	}
	defer found.Close()
	var client string
	for found.Next() {
		if err := found.Scan(append([]any{&client}, columns...)...); err != nil {
			log.Printf("history: %v", err)
			return
		}
		row(client)
	}
}

func (s *Store) times(query string, args ...any) map[string]int64 {
	out := map[string]int64{}
	var ts int64
	s.each(func(client string) { out[client] = ts }, []any{&ts}, query, args...)
	return out
}

// LastSeen is the last handshake of each device.
func (s *Store) LastSeen() map[string]int64 {
	return s.times("SELECT client, MAX(handshake) FROM samples GROUP BY client")
}

// LastOffline is when each device was last seen offline.
func (s *Store) LastOffline(since int64) map[string]int64 {
	return s.times("SELECT client, MAX(ts) FROM samples WHERE ts>=? AND online=0 GROUP BY client", since)
}

// OnlineStarts is since when each device is online.
func (s *Store) OnlineStarts(since int64) map[string]int64 {
	return s.times("SELECT s.client, MIN(s.ts) FROM samples s "+
		"LEFT JOIN (SELECT client, MAX(ts) AS off_ts FROM samples WHERE ts>=? AND online=0 GROUP BY client) o ON o.client=s.client "+
		"WHERE s.ts>=? AND s.online=1 AND (o.off_ts IS NULL OR s.ts > o.off_ts) GROUP BY s.client", since, since)
}

// TrafficBetween is what each device used from since until before until.
func (s *Store) TrafficBetween(since, until int64) map[string]Traffic {
	out := map[string]Traffic{}
	var t Traffic
	s.each(func(client string) { out[client] = t }, []any{&t.RX, &t.TX},
		"SELECT client, SUM(rx), SUM(tx) FROM hourly WHERE hour>=? AND hour<? GROUP BY client", since, until)
	return out
}

// Hourly is what each device used in each hour, both ways together.
func (s *Store) Hourly(since int64) map[string]map[int64]int64 {
	out := map[string]map[int64]int64{}
	var hour, bytes int64
	s.each(func(client string) {
		if out[client] == nil {
			out[client] = map[int64]int64{}
		}
		out[client][hour] = bytes
	}, []any{&hour, &bytes}, "SELECT client, hour, rx+tx FROM hourly WHERE hour>=?", since)
	return out
}

// Connections are when each device came online or went offline, the oldest first.
func (s *Store) Connections(since int64) map[string][]Event {
	out := map[string][]Event{}
	var e Event
	s.each(func(client string) { out[client] = append(out[client], e) }, []any{&e.TS, &e.Type},
		"SELECT client, ts, type FROM events WHERE ts>=? AND client IS NOT NULL AND type IN ('client_online','client_offline') ORDER BY ts, id", since)
	return out
}

// RecentRates are from the first to the last sample of each device.
func (s *Store) RecentRates(since int64) map[string]Rate {
	type sample struct{ ts, rx, tx int64 }
	first, out := map[string]sample{}, map[string]Rate{}
	var now sample
	s.each(func(client string) {
		from, known := first[client]
		if !known {
			first[client] = now
			return
		}
		delete(out, client)
		if secs := float64(now.ts - from.ts); secs > 0 && now.rx >= from.rx && now.tx >= from.tx {
			out[client] = Rate{float64(now.rx-from.rx) / secs, float64(now.tx-from.tx) / secs}
		}
	}, []any{&now.ts, &now.rx, &now.tx}, "SELECT client, ts, rx, tx FROM samples WHERE ts>=? ORDER BY ts", since)
	return out
}
