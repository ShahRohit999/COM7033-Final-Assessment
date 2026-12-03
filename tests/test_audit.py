"""Tests: audit logging, tamper evidence, append-only enforcement (STRIDE: Repudiation / Tampering)."""
import sqlite3

import pytest

from app import audit
from conftest import PW, client_for, make_case, post, text


def entries(app):
    with app.app_context():
        return [dict(r) for r in audit.list_entries(limit=500)[0]][::-1]


def actions(app):
    return [(e["action"], e["outcome"]) for e in entries(app)]


def test_login_events_are_recorded(app, student):
    c = app.test_client()
    post(c, "/login", {"email": student["email"], "password": "bad-password-1"})
    post(c, "/login", {"email": student["email"], "password": PW})
    assert ("auth.login", "failure") in actions(app) and ("auth.login", "success") in actions(app)
    ok = [e for e in entries(app) if e["action"] == "auth.login" and e["outcome"] == "success"][0]
    assert ok["actor_id"] == student["id"] and ok["actor_role"] == "student" and ok["ip"]


def test_case_access_and_changes_are_attributed(app, student, staff, staff_client):
    cid = make_case(app, student["id"])
    staff_client.get(f"/cases/{cid}")
    post(staff_client, f"/cases/{cid}/manage", {"status": "In Progress", "priority": "High", "assigned_staff_id": staff["id"]})
    log = entries(app)
    view = [e for e in log if e["action"] == "case.view"][0]
    assert view["actor_id"] == staff["id"] and view["target_id"] == str(cid)
    assert {"case.status_change", "case.priority_change", "case.assign"} <= {e["action"] for e in log}
    change = [e for e in log if e["action"] == "case.status_change"][0]
    assert change["detail"] == "New -> In Progress"


def test_denied_attempts_are_logged(app, student, student2, student_client):
    other = make_case(app, student2["id"])
    student_client.get(f"/cases/{other}")
    student_client.get("/admin/users")
    denied = [e for e in entries(app) if e["outcome"] == "denied"]
    assert {e["action"] for e in denied} == {"access.denied"} and len(denied) == 2


def test_csrf_failures_are_logged(app):
    app.test_client().post("/login", data={"email": "x@y.z", "password": "p"})
    assert ("security.csrf_failure", "denied") in actions(app)


def test_audit_never_contains_case_content_or_credentials(app, student, student_client):
    post(student_client, "/cases/new", {"category": "Wellbeing", "title": "UNIQUE-TITLE-MARKER-77", "description": "UNIQUE-DESCRIPTION-MARKER-88 plus more text."})
    post(student_client, "/cases/1/reply", {"body": "UNIQUE-REPLY-MARKER-99"})
    blob = open(app.config["AUDIT_DB"], "rb").read()
    for marker in (b"UNIQUE-TITLE-MARKER", b"UNIQUE-DESCRIPTION-MARKER", b"UNIQUE-REPLY-MARKER", PW.encode()):
        assert marker not in blob


def test_chain_verifies_when_untouched(app, student, student_client):
    post(student_client, "/cases/new", {"category": "Other", "title": "Chain test case", "description": "Some detail for the chain test."})
    with app.app_context():
        ok, count, bad = audit.verify_chain()
    assert ok and count >= 2 and bad is None  # login + case.create


def test_database_triggers_block_update_and_delete(app, student):
    app.test_client().get("/login")
    post(app.test_client(), "/login", {"email": student["email"], "password": PW})
    conn = sqlite3.connect(app.config["AUDIT_DB"])
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute("UPDATE audit_log SET outcome = 'success'")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute("DELETE FROM audit_log")
    conn.close()


def _bypass_triggers(app, sql, params=()):
    """Simulate an attacker with raw file access who removes the triggers first."""
    conn = sqlite3.connect(app.config["AUDIT_DB"])
    conn.execute("DROP TRIGGER audit_no_update")
    conn.execute("DROP TRIGGER audit_no_delete")
    conn.execute(sql, params)
    conn.commit()
    conn.close()


def test_tampering_with_an_entry_is_detected(app, student, student_client):
    cid = make_case(app, student["id"])
    student_client.get(f"/cases/{cid}")
    _bypass_triggers(app, "UPDATE audit_log SET actor_id = 999 WHERE action = 'case.view'")
    with app.app_context():
        ok, _, bad = audit.verify_chain()
    assert not ok and bad is not None


def test_deleting_an_entry_is_detected(app, student, student_client):
    cid = make_case(app, student["id"])
    for _ in range(3):
        student_client.get(f"/cases/{cid}")  # audit ids: 1 = login, 2-4 = case.view
    _bypass_triggers(app, "DELETE FROM audit_log WHERE id = 3")
    with app.app_context():
        ok, _, bad = audit.verify_chain()
    assert not ok and bad == 4  # the entry after the gap no longer links


def test_forged_hash_without_key_is_detected(app, student, student_client):
    student_client.get("/cases/")
    _bypass_triggers(app, "UPDATE audit_log SET detail = 'forged', entry_hash = ? WHERE id = 1", ("a" * 64,))
    with app.app_context():
        assert audit.verify_chain()[0] is False


def test_admin_can_review_and_verify_audit_log(app, admin_client, student_client):
    page = text(admin_client.get("/admin/audit"))
    assert "auth.login" in page
    assert "no tampering detected" in text(admin_client.get("/admin/audit/verify", follow_redirects=True))
    assert admin_client.get("/admin/audit?action=auth.login&outcome=success").status_code == 200
    assert admin_client.get("/admin/audit?action=bogus&outcome=bogus&page=zzz").status_code == 200


def test_audit_page_flags_tampering(app, admin_client):
    _bypass_triggers(app, "UPDATE audit_log SET ip = '6.6.6.6' WHERE id = 1")
    assert "AUDIT INTEGRITY FAILURE" in text(admin_client.get("/admin/audit/verify", follow_redirects=True))
    assert "FAILED" in text(admin_client.get("/dashboard"))


def test_admin_user_management_is_audited(app, student, staff, admin_client):
    """Repudiation (R-2): user administration leaves attributable, before->after evidence."""
    post(admin_client, f"/admin/users/{student['id']}/role", {"role": "staff"})
    post(admin_client, f"/admin/users/{staff['id']}/active", {"active": "0"})
    post(admin_client, f"/admin/users/{student['id']}/reset-password")
    post(admin_client, "/admin/users/new", {"full_name": "Audit Person", "email": "audit.person@example.test", "role": "staff"})
    log = {e["action"]: e for e in entries(app) if e["action"].startswith("user.")}
    assert log["user.role_change"]["detail"] == "student -> staff" and log["user.role_change"]["target_id"] == str(student["id"])
    assert {"user.deactivate", "user.password_reset", "user.create"} <= set(log)
    assert all(e["actor_role"] == "admin" for e in log.values())
