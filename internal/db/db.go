// Package db opens OpsDesk's SQLite files for several writers and brings their tables up to date.
package db

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // Pure-Go SQLite driver (no CGO).
)

// Open opens or makes the file, readable by its owner only, and applies the steps of `name` it has not seen yet.
// Step 1 is steps[0]. Readers never block the writer, and a writer waits for another one.
func Open(path, name string, steps ...string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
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
	if err := migrate(d, name, steps); err != nil {
		_ = d.Close()
		return nil, err
	}
	return d, nil
}

func migrate(d *sql.DB, name string, steps []string) error {
	if _, err := d.Exec("CREATE TABLE IF NOT EXISTS schema_migrations (component TEXT NOT NULL, version INTEGER NOT NULL, " +
		"applied_at INTEGER NOT NULL, PRIMARY KEY (component, version))"); err != nil {
		return err
	}
	for i, step := range steps {
		err := Tx(d, func(tx *sql.Tx) error {
			var seen int
			if err := tx.QueryRow("SELECT COUNT(*) FROM schema_migrations WHERE component=? AND version=?", name, i+1).Scan(&seen); err != nil || seen > 0 {
				return err
			}
			if _, err := tx.Exec(step); err != nil {
				return fmt.Errorf("%s step %d: %w", name, i+1, err)
			}
			_, err := tx.Exec("INSERT INTO schema_migrations (component, version, applied_at) VALUES (?,?,?)", name, i+1, time.Now().Unix())
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// Tx runs change in one transaction: all of it or nothing.
func Tx(d *sql.DB, change func(tx *sql.Tx) error) error {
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
