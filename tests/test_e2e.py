"""End-to-end journeys through the HTTP interface, plus CLI commands."""
import re

from app import audit, users_repo
from app.cli import DEMO
from conftest import PW, build_app, client_for, make_user, post, text


def test_full_support_journey_across_all_three_roles(app):
    """register -> submit -> staff triage -> conversation -> close -> archive -> admin oversight -> purge."""
    admin = make_user(app, "admin")
    staff = make_user(app, "staff", name="Sam Support")
    ac, sc, stu = client_for(app, admin), client_for(app, staff), app.test_client()

    # 1. A student registers; staff must approve the registration before the student can sign in
    assert post(stu, "/register", {"full_name": "Jamie Student", "email": "jamie@example.test", "student_id": "S3000001",
                                   "course": "BSc Computing", "password": PW, "password_confirm": PW}).status_code == 302
    blocked = post(stu, "/login", {"email": "jamie@example.test", "password": PW})
    assert blocked.status_code == 200 and "awaiting approval" in text(blocked)
    with app.app_context():
        jamie = users_repo.get_by_email("jamie@example.test")["id"]
    assert "Jamie Student" in text(sc.get("/students/?approval=pending"))
    assert post(sc, f"/students/{jamie}/approval", {"decision": "approved"}).status_code == 302
    assert post(stu, "/login", {"email": "jamie@example.test", "password": PW}).status_code == 302
    resp = post(stu, "/cases/new", {"category": "Disability", "title": "Exam adjustments", "description": "I need extra time in exams due to dyslexia."})
    case_url = resp.headers["Location"]
    cid = int(case_url.rsplit("/", 1)[1])

    # 2. Staff see it in the queue, reply, add a private note and request information
    assert "Exam adjustments" in text(sc.get("/cases/?status=New"))
    post(sc, f"/cases/{cid}/reply", {"body": "Thanks Jamie - please send your diagnostic report."})
    post(sc, f"/cases/{cid}/note", {"note": "Check eligibility for DSA support."})
    post(sc, f"/cases/{cid}/manage", {"status": "Awaiting Student", "priority": "High", "assigned_staff_id": staff["id"]})

    # 3. The student sees the reply and status but never the private note
    page = text(stu.get(case_url))
    assert "diagnostic report" in page and "Awaiting Student" in page and "DSA" not in page
    post(stu, f"/cases/{cid}/reply", {"body": "Report sent via the portal."})
    assert "In Progress" in text(stu.get(case_url))

    # 4. Staff close and archive
    post(sc, f"/cases/{cid}/manage", {"status": "Closed", "priority": "High", "assigned_staff_id": staff["id"]})
    post(sc, f"/cases/{cid}/archive", {"action": "archive"})
    assert "Archived" in text(stu.get(case_url))  # student can still read their record, read-only
    assert post(stu, f"/cases/{cid}/reply", {"body": "late"}).status_code == 403

    # 5. Admin can read and oversee the record, then lawfully deletes it
    assert "extra time" in text(ac.get(case_url))
    post(ac, f"/admin/cases/{cid}/purge", {"confirm": "DELETE", "password": PW})
    assert stu.get(case_url).status_code == 404

    # 6. The whole journey is in the audit trail and the chain is intact
    with app.app_context():
        done = {e["action"] for e in audit.list_entries(limit=500)[0]}
        assert {"user.register", "auth.login", "case.create", "case.reply", "case.note_add", "case.status_change",
                "case.archive", "case.purge"} <= done
        assert audit.verify_chain()[0]


def test_seed_demo_and_verify_audit_cli(tmp_path):
    app = build_app(tmp_path)
    runner = app.test_cli_runner()
    result = runner.invoke(args=["seed-demo"])
    assert result.exit_code == 0 and "Demo data loaded" in result.output
    role, email, *_rest, pw = DEMO[3]
    assert post(app.test_client(), "/login", {"email": email, "password": pw}).status_code == 302
    assert runner.invoke(args=["seed-demo"]).exit_code == 0  # idempotent for users
    assert runner.invoke(args=["verify-audit"]).exit_code == 0


def test_seed_demo_refused_in_production(tmp_path):
    app = build_app(tmp_path, APP_ENV="production", ALLOW_LOCAL_STORE=True)
    result = app.test_cli_runner().invoke(args=["seed-demo"])
    assert result.exit_code != 0 and "Refusing" in result.output
    with app.app_context():
        assert users_repo.list_users()[1] == 0


def test_verify_audit_cli_detects_tampering(tmp_path):
    import sqlite3
    app = build_app(tmp_path)
    make_user(app, "student", email="s@example.test")
    post(app.test_client(), "/login", {"email": "s@example.test", "password": PW})
    conn = sqlite3.connect(app.config["AUDIT_DB"])
    conn.execute("DROP TRIGGER audit_no_update")
    conn.execute("UPDATE audit_log SET ip = '1.2.3.4'")
    conn.commit()
    conn.close()
    result = app.test_cli_runner().invoke(args=["verify-audit"])
    assert result.exit_code == 1 and "TAMPERING" in result.output
