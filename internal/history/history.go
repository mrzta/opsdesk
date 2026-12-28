// Package history provides read-only access to history.db via modernc.org/sqlite,
// matching the queries in opsdesk/history.py. Missing or damaged databases fail
// gracefully so clients.list keeps working.
package history

import (
	"database/sql"
	"os"
	"time"

	_ "modernc.org/sqlite" // Pure-Go SQLite driver (no CGO).
)

// Traffic holds rx/tx byte totals for a client.
type Traffic struct {
	RX int64
	TX int64
}

// Rate holds rx/tx bytes per second for a client.
type Rate struct {
	RX float64
	TX float64
}

// EventRow matches opsdesk/history.py:event_rows.
type EventRow struct {
	TS     int64
	Type   string
	Client string
}

// Store reads activity history from a SQLite history.db file.
type Store struct {
	Path string
}

// New returns a Store pointing at path.
func New(path string) *Store {
	return &Store{Path: path}
}

// HourFloor rounds ts down to the UTC hour start.
func HourFloor(ts int64) int64 {
	return ts - (ts % 3600)
}

// DayBounds returns local [start, end) Unix epochs for the calendar day of now.
func DayBounds(now int64) (int64, int64) {
	t := time.Unix(now, 0).Local()
	start := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
	return start.Unix(), start.AddDate(0, 0, 1).Unix()
}

// MonthBounds returns local [start, end) Unix epochs for the calendar month of now.
func MonthBounds(now int64) (int64, int64) {
	t := time.Unix(now, 0).Local()
	start := time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, t.Location())
	return start.Unix(), start.AddDate(0, 1, 0).Unix()
}

func (s *Store) open() (*sql.DB, error) {
	if s == nil || s.Path == "" {
		return nil, os.ErrNotExist
	}
	if _, err := os.Stat(s.Path); err != nil {
		return nil, err
	}
	return sql.Open("sqlite", "file:"+s.Path+"?mode=ro&_busy_timeout=2000")
}

// LastSeen returns {client: max(handshake)} from samples.
func (s *Store) LastSeen() (map[string]int64, error) {
	out := map[string]int64{}
	db, err := s.open()
	if err != nil {
		return out, err
	}
	defer db.Close()
	rows, err := db.Query("SELECT client, MAX(handshake) AS hs FROM samples GROUP BY client")
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var c string
		var hs sql.NullInt64
		if err := rows.Scan(&c, &hs); err != nil {
			return out, err
		}
		out[c] = hs.Int64
	}
	return out, rows.Err()
}

// TrafficBetween returns {client: (rx, tx)} from hourly in [since, until).
func (s *Store) TrafficBetween(since, until int64) (map[string]Traffic, error) {
	out := map[string]Traffic{}
	db, err := s.open()
	if err != nil {
		return out, err
	}
	defer db.Close()
	rows, err := db.Query(
		"SELECT client, SUM(rx) AS rx, SUM(tx) AS tx FROM hourly WHERE hour>=? AND hour<? GROUP BY client",
		since, until,
	)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var c string
		var rx, tx sql.NullInt64
		if err := rows.Scan(&c, &rx, &tx); err != nil {
			return out, err
		}
		out[c] = Traffic{RX: rx.Int64, TX: tx.Int64}
	}
	return out, rows.Err()
}

// HourlyByClient returns {client: {hour: rx+tx}} from hourly since `since`.
func (s *Store) HourlyByClient(since int64) (map[string]map[int64]int64, error) {
	out := map[string]map[int64]int64{}
	db, err := s.open()
	if err != nil {
		return out, err
	}
	defer db.Close()
	rows, err := db.Query("SELECT client, hour, rx+tx AS b FROM hourly WHERE hour>=?", since)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var c string
		var h, b int64
		if err := rows.Scan(&c, &h, &b); err != nil {
			return out, err
		}
		m := out[c]
		if m == nil {
			m = map[int64]int64{}
			out[c] = m
		}
		m[h] = b
	}
	return out, rows.Err()
}

// LastOffline returns {client: max(ts)} where online=0 since `since`.
func (s *Store) LastOffline(since int64) (map[string]int64, error) {
	out := map[string]int64{}
	db, err := s.open()
	if err != nil {
		return out, err
	}
	defer db.Close()
	rows, err := db.Query("SELECT client, MAX(ts) AS ts FROM samples WHERE ts>=? AND online=0 GROUP BY client", since)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var c string
		var ts sql.NullInt64
		if err := rows.Scan(&c, &ts); err != nil {
			return out, err
		}
		out[c] = ts.Int64
	}
	return out, rows.Err()
}

// OnlineStarts returns {client: start ts of current online run}.
func (s *Store) OnlineStarts(since int64) (map[string]int64, error) {
	out := map[string]int64{}
	db, err := s.open()
	if err != nil {
		return out, err
	}
	defer db.Close()
	rows, err := db.Query(
		"SELECT s.client AS client, MIN(s.ts) AS start FROM samples s "+
			"LEFT JOIN (SELECT client, MAX(ts) AS off_ts FROM samples "+
			"           WHERE ts>=? AND online=0 GROUP BY client) o ON o.client=s.client "+
			"WHERE s.ts>=? AND s.online=1 AND (o.off_ts IS NULL OR s.ts > o.off_ts) "+
			"GROUP BY s.client",
		since, since,
	)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var c string
		var st int64
		if err := rows.Scan(&c, &st); err != nil {
			return out, err
		}
		out[c] = st
	}
	return out, rows.Err()
}

// EventRows returns client_online / client_offline events since `since`, oldest first.
func (s *Store) EventRows(since int64) ([]EventRow, error) {
	var out []EventRow
	db, err := s.open()
	if err != nil {
		return out, err
	}
	defer db.Close()
	rows, err := db.Query(
		"SELECT ts, type, client FROM events WHERE ts>=? AND client IS NOT NULL "+
			"AND type IN ('client_online','client_offline') ORDER BY ts, id",
		since,
	)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var r EventRow
		if err := rows.Scan(&r.TS, &r.Type, &r.Client); err != nil {
			return out, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecentRates computes (rx_per_s, tx_per_s) from oldest and newest raw samples since `since`.
func (s *Store) RecentRates(since int64) (map[string]Rate, error) {
	out := map[string]Rate{}
	db, err := s.open()
	if err != nil {
		return out, err
	}
	defer db.Close()
	rows, err := db.Query("SELECT client, ts, rx, tx FROM samples WHERE ts>=? ORDER BY ts", since)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	type rec struct{ ts, rx, tx int64 }
	first := map[string]rec{}
	last := map[string]rec{}
	for rows.Next() {
		var c string
		var r rec
		if err := rows.Scan(&c, &r.ts, &r.rx, &r.tx); err != nil {
			return out, err
		}
		if _, ok := first[c]; !ok {
			first[c] = r
		}
		last[c] = r
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	for c, a := range first {
		b := last[c]
		dt := b.ts - a.ts
		if dt > 0 && b.rx >= a.rx && b.tx >= a.tx {
			out[c] = Rate{RX: float64(b.rx-a.rx) / float64(dt), TX: float64(b.tx-a.tx) / float64(dt)}
		}
	}
	return out, nil
}
