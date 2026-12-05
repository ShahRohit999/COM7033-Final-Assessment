"""Database layer.

Hybrid persistence, with separate stores for separate trust levels (least privilege / blast-radius reduction):

* users.db  (SQLite)  - identity data, credential hashes and account approval state
* audit.db  (SQLite)  - append-only, hash-chained audit trail
* cases     (MongoDB) - support cases with embedded replies/notes; sensitive free text is encrypted.
              See docstore.py (an embedded SQLite fallback keeps development simple).

Cross-store references are by integer user id only (no foreign keys across stores), so a
compromise or restore of one store does not automatically expose or overwrite the others.
All SQL in the application is parameterised.
"""
import os
import sqlite3

from flask import current_app, g

from .constants import APPROVAL_STATES, ROLES


def _in(values):
    return ",".join("'%s'" % v for v in values)  # constants only, never user input


USERS_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS users (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id           TEXT UNIQUE,
    email                TEXT NOT NULL UNIQUE COLLATE NOCASE,
    full_name            TEXT NOT NULL,
    course               TEXT,
    role                 TEXT NOT NULL CHECK (role IN ({_in(ROLES)})),
    password_hash        TEXT NOT NULL,
    is_active            INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
    must_change_password INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0,1)),
    failed_attempts      INTEGER NOT NULL DEFAULT 0,
    locked_until         TEXT,
    token_version        INTEGER NOT NULL DEFAULT 0,
    created_at           TEXT NOT NULL,
    last_login_at        TEXT,
    approval_status      TEXT NOT NULL DEFAULT 'approved' CHECK (approval_status IN ({_in(APPROVAL_STATES)})),
    approval_note        TEXT,
    approved_by          INTEGER,
    approved_at          TEXT
);
"""

AUDIT_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    actor_id    INTEGER,
    actor_role  TEXT,
    action      TEXT NOT NULL,
    target_type TEXT,
    target_id   TEXT,
    outcome     TEXT NOT NULL,
    ip          TEXT,
    detail      TEXT,
    prev_hash   TEXT NOT NULL,
    entry_hash  TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""

DATABASES = {
    "users": ("USERS_DB", USERS_SCHEMA),
    "audit": ("AUDIT_DB", AUDIT_SCHEMA),
}


def _connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db(name: str) -> sqlite3.Connection:
    """Return the per-request connection for the named database."""
    dbs = g.setdefault("_dbs", {})
    if name not in dbs:
        dbs[name] = _connect(current_app.config[DATABASES[name][0]])
    return dbs[name]


def close_dbs(_exc=None):
    for conn in g.pop("_dbs", {}).values():
        conn.close()


def _migrate_users(conn) -> None:
    """Upgrade a users.db created by an earlier version (adds the approval columns, existing users approved)."""
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)")}
    if "approval_status" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN approval_status TEXT NOT NULL DEFAULT 'approved' "
                     f"CHECK (approval_status IN ({_in(APPROVAL_STATES)}))")
    for name, ddl in (("approval_note", "TEXT"), ("approved_by", "INTEGER"), ("approved_at", "TEXT")):
        if name not in cols:
            conn.execute(f"ALTER TABLE users ADD COLUMN {name} {ddl}")


def init_db(app) -> None:
    """Create tables if absent and restrict file permissions to the owner."""
    os.makedirs(app.instance_path, exist_ok=True)
    for key, schema in DATABASES.values():
        path = app.config[key]
        conn = _connect(path)
        conn.executescript(schema)
        if key == "USERS_DB":
            _migrate_users(conn)
        conn.commit()
        conn.close()
        try:
            os.chmod(path, 0o600)
        except OSError:  # e.g. unsupported filesystem; not fatal
            pass


def init_app(app) -> None:
    app.teardown_appcontext(close_dbs)
    init_db(app)
