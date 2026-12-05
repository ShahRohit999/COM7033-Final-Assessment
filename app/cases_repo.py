"""Data access for support cases (MongoDB documents, or the embedded fallback - see docstore.py).

A case is one document with its replies (``messages``) and internal ``notes`` embedded. Sensitive text arrives
here already encrypted. The function names are the same as the original SQLite version, so routes are unchanged.
"""
from flask import current_app

from .constants import PRIORITIES, STATUSES
from .utils import now_iso

PRIORITY_RANK = {p: i for i, p in enumerate(("Urgent", "High", "Normal", "Low"))}


def store():
    return current_app.extensions["case_store"]


def create_case(student_user_id, category, title_enc, description_enc) -> int:
    now = now_iso()
    return store().insert({
        "student_user_id": student_user_id, "category": category,
        "title_enc": title_enc, "description_enc": description_enc,
        "priority": "Normal", "priority_rank": PRIORITY_RANK["Normal"],
        "status": "New", "assigned_staff_id": None,
        "decision": "Pending", "decision_reason_enc": None, "decided_by": None, "decided_at": None,
        "submitted_at": now, "updated_at": now, "is_archived": False,
        "messages": [], "notes": [],
    })


def get_case(case_id):
    return store().get(case_id)


def _filter(*, student_user_id=None, status=None, category=None, assigned_staff_id=None, unassigned=False,
            decision=None, include_archived=False, open_only=False):
    flt = {}
    if student_user_id is not None:
        flt["student_user_id"] = student_user_id
    if status:
        flt["status"] = status
    elif open_only:
        flt["status"] = {"$ne": "Closed"}
    if category:
        flt["category"] = category
    if assigned_staff_id is not None:
        flt["assigned_staff_id"] = assigned_staff_id
    if unassigned:
        flt["assigned_staff_id"] = None
    if decision:
        flt["decision"] = decision
    if not include_archived:
        flt["is_archived"] = False
    return flt


def list_cases(*, student_user_id=None, status=None, category=None, assigned_staff_id=None, unassigned=False,
               decision=None, include_archived=False, limit=15, offset=0, priority_first=False):
    flt = _filter(student_user_id=student_user_id, status=status, category=category,
                  assigned_staff_id=assigned_staff_id, unassigned=unassigned, decision=decision,
                  include_archived=include_archived)
    sort = ([("priority_rank", 1), ("updated_at", -1), ("id", -1)] if priority_first
            else [("updated_at", -1), ("id", -1)])
    return store().find(flt, sort, offset, limit), store().count(flt)


def status_counts(*, student_user_id=None, assigned_staff_id=None):
    counts = {}
    for s in STATUSES:
        counts[s] = store().count(_filter(student_user_id=student_user_id, assigned_staff_id=assigned_staff_id,
                                          status=s))
    return counts


def count_unassigned_open() -> int:
    return store().count(_filter(unassigned=True, open_only=True))


def count_pending_decisions() -> int:
    """Open, non-archived requests that staff have not yet approved or rejected."""
    return store().count(_filter(decision="Pending", open_only=True))


def count_open_for_staff(staff_id) -> int:
    return store().count(_filter(assigned_staff_id=staff_id, open_only=True))


def student_has_cases(student_user_id) -> bool:
    return store().count({"student_user_id": student_user_id}) > 0


def _set(case_id, **fields):
    store().update(case_id, set={**fields, "updated_at": now_iso()})


def update_student_fields(case_id, category, title_enc, description_enc):
    """Edit the request text. Used by the student (while New) and by staff/admin corrections."""
    _set(case_id, category=category, title_enc=title_enc, description_enc=description_enc)


def set_status(case_id, status):
    assert status in STATUSES
    _set(case_id, status=status)


def set_priority(case_id, priority):
    assert priority in PRIORITIES
    _set(case_id, priority=priority, priority_rank=PRIORITY_RANK[priority])


def set_assigned(case_id, staff_id):
    _set(case_id, assigned_staff_id=staff_id)


def set_archived(case_id, archived: bool):
    _set(case_id, is_archived=bool(archived))


def set_decision(case_id, decision, reason_enc, decided_by):
    """Record the approve/reject decision (decision 'Pending' reopens it and clears the reason)."""
    pending = decision == "Pending"
    _set(case_id, decision=decision, decision_reason_enc=None if pending else reason_enc,
         decided_by=None if pending else decided_by, decided_at=None if pending else now_iso())


def touch(case_id):
    _set(case_id)


def add_message(case_id, author_id, author_role, body_enc):
    now = now_iso()
    store().update(case_id, set={"updated_at": now},
                   push={"messages": {"author_id": author_id, "author_role": author_role,
                                      "body_enc": body_enc, "created_at": now}})


def list_messages(case_id):
    case = get_case(case_id)
    return case["messages"] if case else []


def add_note(case_id, author_id, note_enc):
    now = now_iso()
    store().update(case_id, set={"updated_at": now},
                   push={"notes": {"author_id": author_id, "note_enc": note_enc, "created_at": now}})


def list_notes(case_id):
    case = get_case(case_id)
    return case["notes"] if case else []


def purge_case(case_id):
    """Permanent deletion (messages and notes are embedded, so they go with it). Caller enforces authorisation."""
    store().delete(case_id)
