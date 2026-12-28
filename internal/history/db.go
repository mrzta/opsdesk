package history

import (
	"database/sql"
	"os"
	"time"

	_ "modernc.org/sqlite" // Pure-Go SQLite driver (no CGO).
)

// open opens or makes the file, readable by its owner only, with its tables. Readers never block the writer, and a
// writer waits for another one.
func open(path string) (*sql.DB, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	_ = f.Close()
	d, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	d.SetMaxOpenConns(1)
	if err := migrate(d); err != nil {
		_ = d.Close()
		return nil, err
	}
	return d, nil
}

func migrate(d *sql.DB) error {
	if _, err := d.Exec("CREATE TABLE IF NOT EXISTS schema_migrations (component TEXT NOT NULL, version INTEGER NOT NULL, " +
		"applied_at INTEGER NOT NULL, PRIMARY KEY (component, version))"); err != nil {
		return err
	}
	return inTx(d, func(tx *sql.Tx) error {
		var seen int
		err := tx.QueryRow("SELECT COUNT(*) FROM schema_migrations WHERE component='history' AND version=1").Scan(&seen)
		if err != nil || seen > 0 {
			return err
		}
		if _, err := tx.Exec(schema); err != nil {
			return err
		}
		_, err = tx.Exec("INSERT INTO schema_migrations (component, version, applied_at) VALUES ('history',1,?)", time.Now().Unix())
		return err
	})
}

// inTx runs change in one transaction: all of it or nothing.
func inTx(d *sql.DB, change func(tx *sql.Tx) error) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	if err := change(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}
