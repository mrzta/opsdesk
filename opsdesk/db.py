"""Small versioned migration runner for the shared history.db SQLite file.

Each feature owns a component name (history, monitoring, services, mounts, patching) and
an ordered list of `(version, migration)` pairs. Migrations are applied once per component
and recorded in `schema_migrations`, so existing databases get new columns/tables without
recreating anything. A migration may be a SQL script string, a list of statements, or a
callable taking the sqlite3 connection.
"""

import time


def ensure_column(db, table, column, definition):
    """Add a column to an existing table when it is missing. Safe to call repeatedly."""
    cols = {row[1] for row in db.execute("PRAGMA table_info(%s)" % table)}
    if column not in cols:
        db.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, column, definition))
    return column in cols


def applied_versions(db, component):
    db.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        "component TEXT NOT NULL, version INTEGER NOT NULL, applied_at INTEGER NOT NULL, "
        "PRIMARY KEY (component, version))"
    )
    rows = db.execute("SELECT version FROM schema_migrations WHERE component=?", (component,)).fetchall()
    return {int(r[0]) for r in rows}


def migrate(db, component, migrations):
    """Apply every migration whose version is not recorded yet, in version order."""
    done = applied_versions(db, component)
    ordered = sorted(migrations, key=lambda item: int(item[0]))
    applied_now = []
    for version, migration in ordered:
        version = int(version)
        if version in done:
            continue
        if callable(migration):
            migration(db)
        elif isinstance(migration, str):
            db.executescript(migration)
        else:
            for statement in migration:
                db.execute(statement)
        db.execute(
            "INSERT OR REPLACE INTO schema_migrations (component, version, applied_at) VALUES (?,?,?)",
            (component, version, int(time.time())),
        )
        applied_now.append(version)
    db.commit()
    return applied_now
