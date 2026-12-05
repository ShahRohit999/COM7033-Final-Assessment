"""Data access for the users database. All queries are parameterised."""
from datetime import datetime, timedelta, timezone

from .db import get_db
from .utils import now_iso, parse_iso


def _db():
    return get_db("users")


def create_user(*, email, full_name, role, password_hash, student_id=None, course=None,
                must_change_password=False, approval_status="approved"):
    db = _db()
    with db:
        cur = db.execute(
            "INSERT INTO users (student_id, email, full_name, course, role, password_hash,"
            " must_change_password, created_at, approval_status) VALUES (?,?,?,?,?,?,?,?,?)",
            (student_id.upper() if student_id else None, email.lower(), full_name, course, role,
             password_hash, int(must_change_password), now_iso(), approval_status))
    return cur.lastrowid


def get_user(user_id):
    if user_id is None:
        return None
    return _db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def get_by_email(email):
    return _db().execute("SELECT * FROM users WHERE email = ?", (email.lower(),)).fetchone()


def get_names(ids):
    """Map user id -> row (id, full_name, role, student_id, course) for display."""
    ids = list({i for i in ids if i is not None})
    if not ids:
        return {}
    marks = ",".join("?" * len(ids))
    rows = _db().execute(
        f"SELECT id, full_name, role, student_id, course FROM users WHERE id IN ({marks})", ids)
    return {r["id"]: r for r in rows}


def list_users(*, role=None, q=None, limit=15, offset=0):
    conds, params = [], []
    if role:
        conds.append("role = ?")
        params.append(role)
    if q:
        conds.append("(full_name LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\' OR student_id LIKE ? ESCAPE '\\')")
        params += [_like(q)] * 3
    where = ("WHERE " + " AND ".join(conds)) if conds else ""
    total = _db().execute(f"SELECT COUNT(*) FROM users {where}", params).fetchone()[0]
    rows = _db().execute(f"SELECT * FROM users {where} ORDER BY id LIMIT ? OFFSET ?",
                         [*params, limit, offset]).fetchall()
    return rows, total


def list_active_staff():
    return _db().execute(
        "SELECT id, full_name FROM users WHERE role = 'staff' AND is_active = 1 ORDER BY full_name").fetchall()


def count_by_role():
    rows = _db().execute("SELECT role, COUNT(*) AS n FROM users WHERE is_active = 1 GROUP BY role")
    counts = {"student": 0, "staff": 0, "admin": 0}
    counts.update({r["role"]: r["n"] for r in rows})
    return counts


def is_locked(user) -> bool:
    return bool(user["locked_until"]) and parse_iso(user["locked_until"]) > datetime.now(timezone.utc)


def register_failed_login(user_id, max_attempts, lockout_minutes) -> bool:
    """Increment the failure counter; lock the account when the threshold is reached."""
    db = _db()
    with db:
        db.execute("UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = ?", (user_id,))
        attempts = db.execute("SELECT failed_attempts FROM users WHERE id = ?", (user_id,)).fetchone()[0]
        if attempts >= max_attempts:
            until = (datetime.now(timezone.utc) + timedelta(minutes=lockout_minutes)).isoformat(timespec="seconds")
            db.execute("UPDATE users SET locked_until = ?, failed_attempts = 0 WHERE id = ?", (until, user_id))
            return True
    return False


def record_successful_login(user_id):
    with _db() as db:
        db.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = ? WHERE id = ?",
                   (now_iso(), user_id))


def set_password(user_id, password_hash, must_change=False):
    """Change password and bump token_version, which invalidates every existing session."""
    with _db() as db:
        db.execute("UPDATE users SET password_hash = ?, must_change_password = ?, failed_attempts = 0,"
                   " locked_until = NULL, token_version = token_version + 1 WHERE id = ?",
                   (password_hash, int(must_change), user_id))


def set_active(user_id, active: bool):
    with _db() as db:
        db.execute("UPDATE users SET is_active = ?, token_version = token_version + 1 WHERE id = ?",
                   (int(active), user_id))


def set_role(user_id, role):
    with _db() as db:
        db.execute("UPDATE users SET role = ?, token_version = token_version + 1 WHERE id = ?", (role, user_id))


def count_active_admins() -> int:
    return _db().execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1").fetchone()[0]


def any_admin():
    return _db().execute("SELECT 1 FROM users WHERE role = 'admin' LIMIT 1").fetchone() is not None


def _like(text):
    """Escape LIKE wildcards in user input; used with ESCAPE '\\' and a bound parameter."""
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def list_students(*, q=None, approval=None, limit=15, offset=0):
    where, params = ["role = 'student'"], []
    if approval:
        where.append("approval_status = ?")
        params.append(approval)
    if q:
        where.append("(full_name LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\' OR student_id LIKE ? ESCAPE '\\')")
        params += [_like(q)] * 3
    clause = "WHERE " + " AND ".join(where)
    total = _db().execute(f"SELECT COUNT(*) FROM users {clause}", params).fetchone()[0]
    rows = _db().execute(
        f"SELECT * FROM users {clause} ORDER BY (approval_status = 'pending') DESC, full_name LIMIT ? OFFSET ?",
        [*params, limit, offset]).fetchall()
    return rows, total


def count_pending_students() -> int:
    return _db().execute(
        "SELECT COUNT(*) FROM users WHERE role = 'student' AND approval_status = 'pending'").fetchone()[0]


def update_profile(user_id, *, full_name, email, student_id=None, course=None):
    """Edit identity details. Raises sqlite3.IntegrityError on a duplicate email / student ID."""
    with _db() as db:
        db.execute("UPDATE users SET full_name = ?, email = ?, student_id = ?, course = ? WHERE id = ?",
                   (full_name, email.lower(), student_id.upper() if student_id else None, course, user_id))


def set_approval(user_id, status, note, by_id):
    """Approve or reject a registration. Rejection also ends any session."""
    with _db() as db:
        db.execute("UPDATE users SET approval_status = ?, approval_note = ?, approved_by = ?, approved_at = ?,"
                   " token_version = token_version + 1 WHERE id = ?", (status, note, by_id, now_iso(), user_id))


def list_staff_with_ids():
    return _db().execute("SELECT id, full_name, email, is_active FROM users WHERE role = 'staff' ORDER BY full_name").fetchall()
