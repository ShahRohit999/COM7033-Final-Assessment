"""Central authorisation rules (object-level access control). Keep every 'who may do what' decision here."""


def is_owner(user, case) -> bool:
    return user["role"] == "student" and case["student_user_id"] == user["id"]


def can_view_case(user, case) -> bool:
    """Students: only their own cases. Staff/admin: all (every view is audited)."""
    return is_owner(user, case) or user["role"] in ("staff", "admin")


def can_read_content(user, case) -> bool:
    """Admins administer the system but do not read case content (separation of duties / least privilege)."""
    return is_owner(user, case) or user["role"] == "staff"


def can_edit_request(user, case) -> bool:
    """A student may correct their request only until staff have picked it up."""
    return is_owner(user, case) and case["status"] == "New" and not case["is_archived"]


def can_withdraw(user, case) -> bool:
    return is_owner(user, case) and case["status"] != "Closed" and not case["is_archived"]


def can_reply(user, case) -> bool:
    if case["is_archived"]:
        return False
    if user["role"] == "staff":
        return True
    return is_owner(user, case) and case["status"] != "Closed"
