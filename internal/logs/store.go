package logs

import (
	"database/sql"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/db"
)

// KeepDays is how long lines stay; of more than maxLines the oldest go first.
const (
	KeepDays   = 30
	keepSecs   = KeepDays * 86400
	maxLines   = 100000
	pruneBatch = 2000 // small, so that nobody waits long for the lock
	reopen     = 30 * time.Second
	rateLines  = 3000 // of one sender in rateWindow seconds
	rateWindow = 600
)

const schema = `
CREATE TABLE IF NOT EXISTS logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at REAL NOT NULL,
  app TEXT NOT NULL,
  device TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  level TEXT NOT NULL,
  part TEXT NOT NULL DEFAULT '',
  text TEXT NOT NULL,
  ref TEXT
);
CREATE INDEX IF NOT EXISTS idx_logs_at ON logs (at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_logs_ref ON logs (app, device, ref)
  WHERE ref IS NOT NULL AND ref <> '';
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT);
`

// Entry is one line. Ref is the sender's own name for it, so that sending it twice keeps it once.
type Entry struct {
	At                                float64
	App, Device, Version, Level, Part string
	Text, Ref                         string
}

// Line is an entry as it is read.
type Line struct {
	ID      int64   `json:"id"`
	At      float64 `json:"at"`
	App     string  `json:"app"`
	Device  string  `json:"device"`
	Version string  `json:"version"`
	Level   string  `json:"level"`
	Part    string  `json:"part"`
	Text    string  `json:"text"`
}

// Store is the file. It opens when first needed; a full or locked disk is tried again now and then.
type Store struct {
	Path  string
	mu    sync.Mutex
	d     *sql.DB
	tried time.Time
	rate  map[string][]sent
}

type sent struct {
	at    float64
	count int
}

func (s *Store) open() (*sql.DB, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.d != nil {
		return s.d, nil
	}
	if time.Since(s.tried) < reopen {
		return nil, errors.New("the logs database is not open")
	}
	s.tried = time.Now()
	var err error
	for range 2 {
		if s.d, err = db.Open(s.Path, "logs", schema, "CREATE INDEX IF NOT EXISTS idx_logs_app ON logs (app);\n"+
			"CREATE INDEX IF NOT EXISTS idx_logs_device ON logs (device);"); err == nil {
			return s.d, nil
		}
		if why := err.Error(); !strings.Contains(why, "not a database") && !strings.Contains(why, "malformed") {
			break
		}
		kept := fmt.Sprintf("%s.damaged-%d", s.Path, time.Now().Unix()) // a damaged one is moved aside
		if os.Rename(s.Path, kept) != nil {
			break
		}
		_ = os.Remove(s.Path + "-wal")
		_ = os.Remove(s.Path + "-shm")
	}
	fmt.Fprintf(os.Stderr, "logs database %s: %v\n", s.Path, err) // not through the log: that would come back here
	return nil, err
}

// Close closes the file.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.d != nil {
		_ = s.d.Close()
		s.d = nil
	}
}

// Add keeps entries, and with them what `state` has to remember. Lines that are too old count as accepted.
func (s *Store) Add(entries []Entry, now float64, state map[string]string) (accepted, repeated int, err error) {
	d, err := s.open()
	if err != nil {
		return 0, 0, err
	}
	err = db.Tx(d, func(tx *sql.Tx) error {
		for _, e := range entries {
			if math.IsNaN(e.At) || math.IsInf(e.At, 0) || e.At > now+3600 {
				e.At = now
			}
			if e.At < now-keepSecs {
				accepted++
				continue
			}
			if e.Level != "warn" && e.Level != "error" {
				e.Level = "info"
			}
			var ref any
			if e.Ref != "" {
				ref = e.Ref
			}
			done, err := tx.Exec("INSERT OR IGNORE INTO logs (at,app,device,version,level,part,text,ref) VALUES (?,?,?,?,?,?,?,?)",
				e.At, Cut(e.App, 20), Cut(e.Device, 64), Cut(e.Version, 40), e.Level, Cut(e.Part, 20), Mask(e.Text), ref)
			if err != nil {
				return err
			}
			if n, _ := done.RowsAffected(); n > 0 {
				accepted++
			} else {
				repeated++
			}
		}
		for key, value := range state {
			if _, err := tx.Exec("INSERT INTO kv (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	return accepted, repeated, s.Prune(now, maxLines)
}

// Prune drops lines that are too old, and the oldest of too many.
func (s *Store) Prune(now float64, most int) error {
	d, err := s.open()
	if err != nil {
		return err
	}
	for range 200 {
		var count int
		if err := d.QueryRow("SELECT COUNT(*) FROM logs").Scan(&count); err != nil {
			return err
		}
		done, err := d.Exec("DELETE FROM logs WHERE id IN (SELECT id FROM logs WHERE at < ? ORDER BY at, id LIMIT ?)", now-keepSecs, pruneBatch)
		if err != nil {
			return err
		}
		gone, _ := done.RowsAffected()
		if left := count - int(gone); gone < pruneBatch && left > most {
			if _, err = d.Exec("DELETE FROM logs WHERE id IN (SELECT id FROM logs ORDER BY at, id LIMIT ?)", min(pruneBatch, left-most)); err != nil {
				return err
			}
		} else if gone < pruneBatch {
			return nil
		}
	}
	return nil
}

// Filter says which lines to read: those before line Before (older), or after line After (newer).
type Filter struct {
	App, Device, Level, Text string
	Before, After            int64
	Limit                    int
}

// Page is what a Filter found, newest first.
type Page struct {
	Lines         []Line
	More          bool
	Apps, Devices []string
	Total         int
}

// List reads lines.
func (s *Store) List(f Filter) (Page, error) {
	out := Page{Lines: []Line{}, Apps: []string{}, Devices: []string{}}
	d, err := s.open()
	if err != nil {
		return out, err
	}
	where, args := []string{"1=1"}, []any{}
	add := func(clause string, more ...any) { where, args = append(where, clause), append(args, more...) }
	if f.App != "" {
		add("app=?", f.App)
	}
	if f.Device != "" {
		add("device=?", f.Device)
	}
	switch f.Level {
	case "warn":
		add("level IN ('warn','error')")
	case "error", "info":
		add("level=?", f.Level)
	}
	if f.Text != "" {
		add("instr(lower(text), lower(?)) > 0", f.Text)
	}
	if err := d.QueryRow("SELECT COUNT(*) FROM logs WHERE "+strings.Join(where, " AND "), args...).Scan(&out.Total); err != nil {
		return out, err
	}
	if f.Before > 0 { // from that line's place in the list: a PC may send old lines late, with a higher id
		var at float64
		switch err := d.QueryRow("SELECT at FROM logs WHERE id=?", f.Before).Scan(&at); {
		case errors.Is(err, sql.ErrNoRows):
			add("id < ?", f.Before)
		case err != nil:
			return out, err
		default:
			add("(at < ? OR (at = ? AND id < ?))", at, at, f.Before)
		}
	}
	order := "at DESC, id DESC"
	if f.After > 0 {
		add("id > ?", f.After)
		if f.Before <= 0 {
			order = "id"
		}
	}
	if f.Limit == 0 {
		f.Limit = 100
	}
	f.Limit = max(1, min(f.Limit, 200))
	found, err := d.Query("SELECT id, at, app, device, version, level, part, text FROM logs WHERE "+
		strings.Join(where, " AND ")+" ORDER BY "+order+" LIMIT ?", append(args, f.Limit+1)...)
	if err != nil {
		return out, err
	}
	defer found.Close()
	for found.Next() {
		var l Line
		if err := found.Scan(&l.ID, &l.At, &l.App, &l.Device, &l.Version, &l.Level, &l.Part, &l.Text); err != nil {
			return out, err
		}
		out.Lines = append(out.Lines, l)
	}
	if err := found.Err(); err != nil {
		return out, err
	}
	if len(out.Lines) > f.Limit {
		out.Lines, out.More = out.Lines[:f.Limit], true
	}
	if order == "id" {
		slices.Reverse(out.Lines)
	}
	if out.Apps, err = names(d, "SELECT DISTINCT app FROM logs ORDER BY app"); err == nil {
		out.Devices, err = names(d, "SELECT DISTINCT device FROM logs WHERE device <> '' ORDER BY device")
	}
	return out, err
}

func names(d *sql.DB, query string) ([]string, error) {
	out := []string{}
	found, err := d.Query(query)
	if err != nil {
		return out, err
	}
	defer found.Close()
	for found.Next() {
		var name string
		if err := found.Scan(&name); err != nil {
			return out, err
		}
		out = append(out, name)
	}
	return out, found.Err()
}

func (s *Store) state(key string) string {
	d, err := s.open()
	if err != nil {
		return ""
	}
	var value string
	_ = d.QueryRow("SELECT value FROM kv WHERE key=?", key).Scan(&value)
	return value
}

// Allowed is whether a sender may send count more lines now.
func (s *Store) Allowed(sender string, count int, now float64) bool {
	if count == 0 {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rate == nil {
		s.rate = map[string][]sent{}
	}
	if len(s.rate) > 1000 {
		for k, v := range s.rate {
			if now-v[len(v)-1].at > rateWindow {
				delete(s.rate, k)
			}
		}
	}
	recent := slices.DeleteFunc(s.rate[sender], func(x sent) bool { return now-x.at > rateWindow })
	total := count
	for _, x := range recent {
		total += x.count
	}
	if total <= rateLines {
		recent = append(recent, sent{now, count})
	}
	if len(recent) > 0 {
		s.rate[sender] = recent
	}
	return total <= rateLines
}
