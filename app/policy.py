"""Central authorisation rules (object-level access control). Keep every 'who may do what' decision here.

Roles:
* student - only their own requests.
* staff   - manage every student's account and requests (view, edit, reply, approve/reject, assign, archive).
* admin   - everything staff can do, plus accounts of staff/admins, the audit log and permanent deletion.
Every staff/admin read or change is written to the audit trail.
"""


def is_owner(user, case) -> bool:
    return user["role"] == "student" and case["student_user_id"] == user["id"]


def is_staff_like(user) -> bool:
    return user["role"] in ("staff", "admin")


def can_view_case(user, case) -> bool:
    return is_owner(user, case) or is_staff_like(user)


def can_read_content(user, case) -> bool:
    return can_view_case(user, case)


def can_edit_request(user, case) -> bool:
    """A student may correct their request only until staff have picked it up."""
    return is_owner(user, case) and case["status"] == "New" and not case["is_archived"]


def can_staff_edit(user, case) -> bool:
    """Staff/admin may correct a student's request details (category, title, description, priority)."""
    return is_staff_like(user) and not case["is_archived"]


def can_decide(user, case) -> bool:
    """Approve or reject a request."""
    return is_staff_like(user) and not case["is_archived"]


def can_withdraw(user, case) -> bool:
    return is_owner(user, case) and case["status"] != "Closed" and not case["is_archived"]


def can_reply(user, case) -> bool:
    if case["is_archived"]:
        return False
    if is_staff_like(user):
        return True
    return is_owner(user, case) and case["status"] != "Closed"
