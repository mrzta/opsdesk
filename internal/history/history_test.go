package history

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestMissingAndDamagedDB(t *testing.T) {
	missing := New(filepath.Join(t.TempDir(), "missing.db"))
	seen, err := missing.LastSeen()
	if err == nil || len(seen) != 0 {
		t.Fatalf("expected error + empty map for missing db, got %v %v", seen, err)
	}

	damagedPath := filepath.Join(t.TempDir(), "damaged.db")
	if err := os.WriteFile(damagedPath, []byte("not a sqlite database"), 0o600); err != nil {
		t.Fatal(err)
	}
	damaged := New(damagedPath)
	seen, err = damaged.LastSeen()
	if err == nil || len(seen) != 0 {
		t.Fatalf("expected error + empty map for damaged db, got %v %v", seen, err)
	}
}

func TestReadQueries(t *testing.T) {
	p := filepath.Join(t.TempDir(), "history.db")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`CREATE TABLE samples (ts INTEGER, client TEXT, rx INTEGER, tx INTEGER, handshake INTEGER, online INTEGER)`,
		`CREATE TABLE hourly (client TEXT, hour INTEGER, rx INTEGER, tx INTEGER)`,
		`CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, type TEXT, client TEXT, detail TEXT)`,
		`INSERT INTO samples VALUES (1000, 'phone', 100, 200, 999, 1)`,
		`INSERT INTO samples VALUES (1060, 'phone', 400, 500, 1055, 1)`,
		`INSERT INTO hourly VALUES ('phone', 0, 500, 300)`,
		`INSERT INTO events (ts, type, client, detail) VALUES (1010, 'client_offline', 'phone', '')`,
		`INSERT INTO events (ts, type, client, detail) VALUES (1050, 'client_online', 'phone', '')`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()

	st := New(p)
	seen, err := st.LastSeen()
	if err != nil || seen["phone"] != 1055 {
		t.Fatalf("LastSeen = %v err=%v", seen, err)
	}
	tr, err := st.TrafficBetween(0, 3600)
	if err != nil || tr["phone"].RX != 500 || tr["phone"].TX != 300 {
		t.Fatalf("TrafficBetween = %v err=%v", tr, err)
	}
	evs, err := st.EventRows(0)
	if err != nil || len(evs) != 2 {
		t.Fatalf("EventRows = %v err=%v", evs, err)
	}
	rates, err := st.RecentRates(900)
	if err != nil || rates["phone"].RX != 5 || rates["phone"].TX != 5 {
		t.Fatalf("RecentRates = %v err=%v", rates, err)
	}
}
