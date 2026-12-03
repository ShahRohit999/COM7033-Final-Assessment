"""Data access for the cases database. Sensitive text arrives here already encrypted."""
from .constants import STATUSES
from .db import get_db
from .utils import now_iso


def _db():
    return get_db("cases")


def create_case(student_user_id, category, title_enc, description_enc) -> int:
    now = now_iso()
    db = _db()
    with db:
        cur = db.execute(
            "INSERT INTO cases (student_user_id, category, title_enc, description_enc, submitted_at, updated_at)"
            " VALUES (?,?,?,?,?,?)", (student_user_id, category, title_enc, description_enc, now, now))
    return cur.lastrowid


def get_case(case_id):
    return _db().execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()


def list_cases(*, student_user_id=None, status=None, category=None, assigned_staff_id=None,
               unassigned=False, include_archived=False, limit=15, offset=0, priority_first=False):
    """Filtered, paginated listing. WHERE fragments are constants; every value is a bound parameter."""
    where, params = [], []
    if student_user_id is not None:
        where.append("student_user_id = ?")
        params.append(student_user_id)
    if status:
        where.append("status = ?")
        params.append(status)
    if category:
        where.append("category = ?")
        params.append(category)
    if assigned_staff_id is not None:
        where.append("assigned_staff_id = ?")
        params.append(assigned_staff_id)
    if unassigned:
        where.append("assigned_staff_id IS NULL")
    if not include_archived:
        where.append("is_archived = 0")
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    order = ("CASE priority WHEN 'Urgent' THEN 0 WHEN 'High' THEN 1 WHEN 'Normal' THEN 2 ELSE 3 END, "
             "updated_at DESC, id DESC") if priority_first else "updated_at DESC, id DESC"
    total = _db().execute(f"SELECT COUNT(*) FROM cases {clause}", params).fetchone()[0]
    rows = _db().execute(f"SELECT * FROM cases {clause} ORDER BY {order} LIMIT ? OFFSET ?",
                         [*params, limit, offset]).fetchall()
    return rows, total


def status_counts(*, student_user_id=None, assigned_staff_id=None):
    where, params = ["is_archived = 0"], []
    if student_user_id is not None:
        where.append("student_user_id = ?")
        params.append(student_user_id)
    if assigned_staff_id is not None:
        where.append("assigned_staff_id = ?")
        params.append(assigned_staff_id)
    rows = _db().execute(
        f"SELECT status, COUNT(*) AS n FROM cases WHERE {' AND '.join(where)} GROUP BY status", params)
    counts = {s: 0 for s in STATUSES}
    counts.update({r["status"]: r["n"] for r in rows})
    return counts


def count_unassigned_open() -> int:
    return _db().execute("SELECT COUNT(*) FROM cases WHERE assigned_staff_id IS NULL AND is_archived = 0"
                         " AND status != 'Closed'").fetchone()[0]


def update_student_fields(case_id, category, title_enc, description_enc):
    with _db() as db:
        db.execute("UPDATE cases SET category = ?, title_enc = ?, description_enc = ?, updated_at = ? WHERE id = ?",
                   (category, title_enc, description_enc, now_iso(), case_id))


def set_status(case_id, status):
    with _db() as db:
        db.execute("UPDATE cases SET status = ?, updated_at = ? WHERE id = ?", (status, now_iso(), case_id))


def set_priority(case_id, priority):
    with _db() as db:
        db.execute("UPDATE cases SET priority = ?, updated_at = ? WHERE id = ?", (priority, now_iso(), case_id))


def set_assigned(case_id, staff_id):
    with _db() as db:
        db.execute("UPDATE cases SET assigned_staff_id = ?, updated_at = ? WHERE id = ?",
                   (staff_id, now_iso(), case_id))


def set_archived(case_id, archived: bool):
    with _db() as db:
        db.execute("UPDATE cases SET is_archived = ?, updated_at = ? WHERE id = ?",
                   (int(archived), now_iso(), case_id))


def touch(case_id):
    with _db() as db:
        db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now_iso(), case_id))


def add_message(case_id, author_id, author_role, body_enc):
    with _db() as db:
        db.execute("INSERT INTO case_messages (case_id, author_id, author_role, body_enc, created_at)"
                   " VALUES (?,?,?,?,?)", (case_id, author_id, author_role, body_enc, now_iso()))
        db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now_iso(), case_id))


def list_messages(case_id):
    return _db().execute("SELECT * FROM case_messages WHERE case_id = ? ORDER BY id", (case_id,)).fetchall()


def add_note(case_id, author_id, note_enc):
    with _db() as db:
        db.execute("INSERT INTO internal_notes (case_id, author_id, note_enc, created_at) VALUES (?,?,?,?)",
                   (case_id, author_id, note_enc, now_iso()))
        db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now_iso(), case_id))


def list_notes(case_id):
    return _db().execute("SELECT * FROM internal_notes WHERE case_id = ? ORDER BY id", (case_id,)).fetchall()


def purge_case(case_id):
    """Permanent deletion (messages and notes cascade). Caller must enforce authorisation."""
    with _db() as db:
        db.execute("DELETE FROM cases WHERE id = ?", (case_id,))
