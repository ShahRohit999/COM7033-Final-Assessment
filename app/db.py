"""Database layer.

Three *separate* SQLite databases are used (least privilege / blast-radius reduction):

* users.db  - identity data and credential hashes
* cases.db  - support cases, messages and internal notes (sensitive free text is encrypted)
* audit.db  - append-only, hash-chained audit trail

Cross-database references are by integer user id only (no foreign keys across files), so a
compromise or restore of one store does not automatically expose or overwrite the others.
All SQL in the application is parameterised.
"""
import os
import sqlite3

from flask import current_app, g

from .constants import CATEGORIES, PRIORITIES, ROLES, STATUSES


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
    last_login_at        TEXT
);
"""

CASES_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS cases (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    student_user_id   INTEGER NOT NULL,
    category          TEXT NOT NULL CHECK (category IN ({_in(CATEGORIES)})),
    title_enc         BLOB NOT NULL,
    description_enc   BLOB NOT NULL,
    priority          TEXT NOT NULL DEFAULT 'Normal' CHECK (priority IN ({_in(PRIORITIES)})),
    status            TEXT NOT NULL DEFAULT 'New' CHECK (status IN ({_in(STATUSES)})),
    assigned_staff_id INTEGER,
    submitted_at      TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    is_archived       INTEGER NOT NULL DEFAULT 0 CHECK (is_archived IN (0,1))
);
CREATE INDEX IF NOT EXISTS idx_cases_student ON cases(student_user_id);
CREATE INDEX IF NOT EXISTS idx_cases_status  ON cases(status, is_archived);

CREATE TABLE IF NOT EXISTS case_messages (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    author_id   INTEGER NOT NULL,
    author_role TEXT NOT NULL,
    body_enc    BLOB NOT NULL,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_case ON case_messages(case_id);

CREATE TABLE IF NOT EXISTS internal_notes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id    INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    author_id  INTEGER NOT NULL,
    note_enc   BLOB NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notes_case ON internal_notes(case_id);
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
    "cases": ("CASES_DB", CASES_SCHEMA),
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


def init_db(app) -> None:
    """Create tables if absent and restrict file permissions to the owner."""
    os.makedirs(app.instance_path, exist_ok=True)
    for key, schema in DATABASES.values():
        path = app.config[key]
        conn = _connect(path)
        conn.executescript(schema)
        conn.commit()
        conn.close()
        try:
            os.chmod(path, 0o600)
        except OSError:  # e.g. unsupported filesystem; not fatal
            pass


def init_app(app) -> None:
    app.teardown_appcontext(close_dbs)
    init_db(app)
