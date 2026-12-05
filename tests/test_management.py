"""Staff/admin management of students, requests and staff accounts; approval workflows."""
import sqlite3

import pytest

from app import audit, users_repo
from conftest import PW, build_app, client_for, login, make_case, make_user, post, text


def register(client, email="newbie@example.test", sid="S5000001", name="Nina Newbie"):
    return post(client, "/register", {"full_name": name, "email": email, "student_id": sid, "course": "BSc Maths",
                                      "password": PW, "password_confirm": PW})


def url_for_students_done(page):
    """A staff member (not an admin) must not be sent to an admin-only page after issuing a password."""
    return 'href="/students/"' in page and 'href="/admin/users"' not in page


def uid(app, email):
    with app.app_context():
        return users_repo.get_by_email(email)["id"]


# ------------------------------------------------------------------ registration approval
def test_new_registration_is_pending_and_cannot_sign_in(app):
    c = app.test_client()
    assert register(c).status_code == 302
    resp = login(c, "newbie@example.test")
    assert resp.status_code == 200 and "awaiting approval" in text(resp)
    assert c.get("/dashboard").status_code == 302  # no session was created
    with app.app_context():
        assert users_repo.get_by_email("newbie@example.test")["approval_status"] == "pending"


def test_wrong_password_for_pending_account_reveals_nothing(app):
    c = app.test_client()
    register(c)
    resp = login(c, "newbie@example.test", "Wrong-Password-123")
    assert "awaiting approval" not in text(resp) and "Invalid email or password" in text(resp)


def test_staff_can_approve_then_student_signs_in(app, staff_client):
    register(app.test_client())
    sid = uid(app, "newbie@example.test")
    assert "Nina Newbie" in text(staff_client.get("/students/?approval=pending"))
    assert post(staff_client, f"/students/{sid}/approval", {"decision": "approved"}).status_code == 302
    assert login(app.test_client(), "newbie@example.test").status_code == 302


def test_rejection_requires_a_reason_and_blocks_sign_in(app, admin_client):
    register(app.test_client())
    sid = uid(app, "newbie@example.test")
    post(admin_client, f"/students/{sid}/approval", {"decision": "rejected", "note": ""})
    with app.app_context():
        assert users_repo.get_user(sid)["approval_status"] == "pending"
    post(admin_client, f"/students/{sid}/approval", {"decision": "rejected", "note": "Not an enrolled student."})
    resp = login(app.test_client(), "newbie@example.test")
    assert resp.status_code == 200 and "not approved" in text(resp)


def test_revoking_approval_ends_an_active_session(app, student, student_client, staff_client):
    assert student_client.get("/dashboard").status_code == 200
    post(staff_client, f"/students/{student['id']}/approval", {"decision": "rejected", "note": "Registration error."})
    assert student_client.get("/dashboard").status_code == 302


def test_approval_can_be_switched_off_by_configuration(tmp_path):
    app = build_app(tmp_path, STUDENT_APPROVAL_REQUIRED=False)
    register(app.test_client())
    assert login(app.test_client(), "newbie@example.test").status_code == 302


# ------------------------------------------------------------------ who may manage students
def test_only_staff_and_admin_reach_student_management(app, student_client, staff_client, admin_client, student):
    assert student_client.get("/students/").status_code == 403
    assert post(student_client, f"/students/{student['id']}/edit",
                {"full_name": "Hacker", "email": "x@example.test", "student_id": "S9999999", "course": "X1"}).status_code == 403
    assert staff_client.get("/students/").status_code == 200
    assert admin_client.get("/students/").status_code == 200
    assert student_client.get("/students/", follow_redirects=False).status_code == 403


def test_student_pages_are_students_only_not_staff_or_admin_accounts(app, staff, staff_client):
    assert staff_client.get(f"/students/{staff['id']}").status_code == 404


def test_staff_search_and_detail_show_students_requests(app, student, staff_client):
    make_case(app, student["id"], "Laptop broken", "My laptop broke and I cannot do my work at all.")
    assert student["name"] in text(staff_client.get("/students/?q=" + student["name"].split()[1]))
    assert "No students found" in text(staff_client.get("/students/?q=zzzznomatch"))
    page = text(staff_client.get(f"/students/{student['id']}"))
    assert "Laptop broken" in page and student["email"] in page


def test_search_treats_wildcards_literally(app, student, staff_client):
    assert "No students found" in text(staff_client.get("/students/?q=%25"))


def test_staff_edits_student_name_email_id_course_and_it_is_audited(app, student, staff_client):
    resp = post(staff_client, f"/students/{student['id']}/edit", {
        "full_name": "Renamed Student", "email": "renamed@example.test", "student_id": "S7000001", "course": "BA History"})
    assert resp.status_code == 302
    with app.app_context():
        u = users_repo.get_user(student["id"])
        assert (u["full_name"], u["email"], u["student_id"], u["course"]) == (
            "Renamed Student", "renamed@example.test", "S7000001", "BA History")
        entry = [e for e in audit.list_entries(limit=100)[0] if e["action"] == "student.update"][0]
        assert "full_name" in entry["detail"] and "Renamed" not in entry["detail"] and "renamed@" not in entry["detail"]


def test_edit_rejects_duplicates_and_invalid_input(app, student, student2, staff_client):
    dup = post(staff_client, f"/students/{student['id']}/edit", {
        "full_name": "Okay Name", "email": student2["email"], "student_id": "S7000002", "course": "BA History"})
    assert dup.status_code == 200 and "already uses" in text(dup)
    bad = post(staff_client, f"/students/{student['id']}/edit", {
        "full_name": "<script>x</script>", "email": "nope", "student_id": "!", "course": ""})
    assert bad.status_code == 200 and "valid email" in text(bad)


def test_staff_creates_student_with_one_time_password_and_forced_change(app, staff_client):
    resp = post(staff_client, "/students/new", {"full_name": "Walk In", "email": "walkin@example.test",
                                                 "student_id": "S8000001", "course": "BSc Physics"})
    assert resp.status_code == 200 and "temporary password" in text(resp).lower()
    page = text(resp)
    assert url_for_students_done(page)
    temp = page.split('<code class="pw">')[1].split("</code>")[0]
    c = app.test_client()
    assert login(c, "walkin@example.test", temp).status_code == 302
    assert c.get("/cases/").status_code == 302  # forced to change password first


def test_staff_can_disable_and_reset_student(app, student, student_client, staff_client):
    assert post(staff_client, f"/students/{student['id']}/reset-password").status_code == 200
    assert student_client.get("/dashboard").status_code == 302  # old sessions ended by reset
    post(staff_client, f"/students/{student['id']}/active", {"active": "0"})
    assert login(app.test_client(), student["email"]).status_code in (200, 401)
    post(staff_client, f"/students/{student['id']}/active", {"active": "1"})
    with app.app_context():
        assert users_repo.get_user(student["id"])["is_active"] == 1


# ------------------------------------------------------------------ admin controls all staff information
def test_staff_cannot_use_admin_user_management(app, staff, staff_client, student):
    for url in ("/admin/users", f"/admin/users/{staff['id']}", f"/admin/users/{staff['id']}/edit"):
        assert staff_client.get(url).status_code == 403
    assert post(staff_client, f"/admin/users/{staff['id']}/role", {"role": "admin"}).status_code == 403
    assert post(staff_client, f"/admin/users/{staff['id']}/edit", {"full_name": "X Y", "email": "a@b.test"}).status_code == 403


def test_admin_edits_staff_details_and_sees_workload(app, staff, student, admin_client):
    cid = make_case(app, student["id"])
    post(admin_client, f"/cases/{cid}/manage", {"status": "In Progress", "priority": "Normal",
                                                 "assigned_staff_id": staff["id"]})
    page = text(admin_client.get("/admin/users?role=staff"))
    assert staff["name"] in page and "Open cases" in page
    resp = post(admin_client, f"/admin/users/{staff['id']}/edit",
                {"full_name": "Sam Renamed", "email": "sam.renamed@example.test"})
    assert resp.status_code == 302
    with app.app_context():
        u = users_repo.get_user(staff["id"])
        assert u["full_name"] == "Sam Renamed" and u["email"] == "sam.renamed@example.test"
    assert "1 assigned" in text(admin_client.get(f"/admin/users/{staff['id']}"))


def test_admin_can_create_disable_and_reset_staff(app, admin_client):
    resp = post(admin_client, "/admin/users/new", {"full_name": "New Staffer", "email": "newstaff@example.test", "role": "staff"})
    assert resp.status_code == 200
    sid = uid(app, "newstaff@example.test")
    post(admin_client, f"/admin/users/{sid}/active", {"active": "0"})
    with app.app_context():
        assert users_repo.get_user(sid)["is_active"] == 0


# ------------------------------------------------------------------ requests: staff/admin edit and decide
def test_staff_corrects_request_details_and_student_is_told(app, student, student_client, staff_client):
    cid = make_case(app, student["id"], "Wrong title", "This is the original description of the problem here.", "Other")
    resp = post(staff_client, f"/cases/{cid}/staff-edit", {
        "category": "Financial", "title": "Corrected title", "description": "Corrected description of the problem here."})
    assert resp.status_code == 302
    page = text(student_client.get(f"/cases/{cid}"))
    assert "Corrected title" in page and "Corrected description" in page and "Financial" in page
    assert "updated the details of this request (category, title, description)" in page
    with app.app_context():
        e = [x for x in audit.list_entries(limit=100)[0] if x["action"] == "case.staff_edit"][0]
        assert e["detail"] == "fields=category,title,description"


def test_staff_edit_form_prefills_and_rejects_invalid(app, student, staff_client):
    cid = make_case(app, student["id"], "Prefilled title here", "Prefilled description text for the case.")
    assert "Prefilled title here" in text(staff_client.get(f"/cases/{cid}/staff-edit"))
    bad = post(staff_client, f"/cases/{cid}/staff-edit", {"category": "Nope", "title": "x", "description": "short"})
    assert bad.status_code == 200 and "valid support category" in text(bad)


def test_student_cannot_staff_edit_or_decide(app, student, student_client):
    cid = make_case(app, student["id"])
    assert student_client.get(f"/cases/{cid}/staff-edit").status_code == 403
    assert post(student_client, f"/cases/{cid}/decision", {"decision": "Approved", "reason": "I approve myself"}).status_code == 403
    with app.app_context():
        from app import cases_repo
        assert cases_repo.get_case(cid)["decision"] == "Pending"


def test_approval_decision_is_visible_to_student_with_reason(app, student, student_client, staff_client):
    cid = make_case(app, student["id"])
    assert "waiting for a decision" in text(student_client.get(f"/cases/{cid}"))
    assert post(staff_client, f"/cases/{cid}/decision",
                {"decision": "Approved", "reason": "Eligible for the hardship fund."}).status_code == 302
    page = text(student_client.get(f"/cases/{cid}"))
    assert "Decision: Approved" in page and "Eligible for the hardship fund." in page and "In Progress" in page


def test_rejection_closes_the_request_and_needs_a_reason(app, student, student_client, admin_client):
    cid = make_case(app, student["id"])
    post(admin_client, f"/cases/{cid}/decision", {"decision": "Rejected", "reason": ""})
    with app.app_context():
        from app import cases_repo
        assert cases_repo.get_case(cid)["decision"] == "Pending"
    post(admin_client, f"/cases/{cid}/decision", {"decision": "Rejected", "reason": "Outside the scope of this service."})
    page = text(student_client.get(f"/cases/{cid}"))
    assert "Decision: Rejected" in page and "Outside the scope" in page and "Closed" in page


def test_decision_can_be_reopened_and_filtered(app, student, staff_client):
    cid = make_case(app, student["id"])
    post(staff_client, f"/cases/{cid}/decision", {"decision": "Approved", "reason": "Looks fine to proceed."})
    assert f"SR-{cid:06d}" in text(staff_client.get("/cases/?decision=Approved"))
    assert f"SR-{cid:06d}" not in text(staff_client.get("/cases/?decision=Pending"))
    post(staff_client, f"/cases/{cid}/decision", {"decision": "Pending", "reason": ""})
    assert f"SR-{cid:06d}" in text(staff_client.get("/cases/?decision=Pending"))


def test_invalid_decision_value_is_rejected(app, student, staff_client):
    cid = make_case(app, student["id"])
    assert post(staff_client, f"/cases/{cid}/decision", {"decision": "Maybe", "reason": "whatever"}).status_code == 400


def test_archived_cases_cannot_be_edited_or_decided(app, student, staff_client):
    cid = make_case(app, student["id"])
    post(staff_client, f"/cases/{cid}/manage", {"status": "Closed", "priority": "Normal", "assigned_staff_id": ""})
    post(staff_client, f"/cases/{cid}/archive", {"action": "archive"})
    assert post(staff_client, f"/cases/{cid}/decision", {"decision": "Approved", "reason": "late decision"}).status_code == 302
    with app.app_context():
        from app import cases_repo
        assert cases_repo.get_case(cid)["decision"] == "Pending"


# ------------------------------------------------------------------ dashboards, title, upgrade path
def test_dashboards_show_pending_work(app, staff_client, admin_client, student):
    register(app.test_client())
    make_case(app, student["id"])
    for c in (staff_client, admin_client):
        page = text(c.get("/dashboard"))
        assert "awaiting approval" in page and "awaiting a decision" in page
    assert "SQLite" in text(admin_client.get("/dashboard")) and "Embedded document store" in text(admin_client.get("/dashboard"))
    assert 'class="count-badge"' in text(staff_client.get("/dashboard"))


def test_home_page_opens_with_the_big_system_title(app):
    page = text(app.test_client().get("/"))
    assert '<h1 class="site-title">Student Support Case Management System</h1>' in page
    assert "<title>Welcome · Student Support Case Management System</title>" in page


def test_users_database_from_the_previous_version_is_upgraded_in_place(tmp_path):
    legacy = tmp_path / "users.db"
    conn = sqlite3.connect(legacy)
    conn.executescript("""CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, student_id TEXT UNIQUE,
        email TEXT NOT NULL UNIQUE, full_name TEXT NOT NULL, course TEXT, role TEXT NOT NULL,
        password_hash TEXT NOT NULL, is_active INTEGER NOT NULL DEFAULT 1, must_change_password INTEGER NOT NULL DEFAULT 0,
        failed_attempts INTEGER NOT NULL DEFAULT 0, locked_until TEXT, token_version INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL, last_login_at TEXT);
        INSERT INTO users (email, full_name, role, password_hash, created_at, student_id, course)
        VALUES ('old@example.test', 'Old Student', 'student', 'x', '2026-01-01T00:00:00+00:00', 'S1234567', 'BSc');""")
    conn.commit()
    conn.close()
    app = build_app(tmp_path)
    with app.app_context():
        u = users_repo.get_by_email("old@example.test")
        assert u["approval_status"] == "approved"  # existing students are not locked out by the upgrade


def test_legacy_sqlite_cases_migrate_into_the_document_store(tmp_path):
    from app import cases_repo, security
    cases_db = tmp_path / "cases.db"
    conn = sqlite3.connect(cases_db)
    conn.executescript("""
        CREATE TABLE cases (id INTEGER PRIMARY KEY, student_user_id INTEGER, category TEXT, title_enc BLOB, description_enc BLOB,
          priority TEXT, status TEXT, assigned_staff_id INTEGER, submitted_at TEXT, updated_at TEXT, is_archived INTEGER);
        CREATE TABLE case_messages (id INTEGER PRIMARY KEY, case_id INTEGER, author_id INTEGER, author_role TEXT, body_enc BLOB, created_at TEXT);
        CREATE TABLE internal_notes (id INTEGER PRIMARY KEY, case_id INTEGER, author_id INTEGER, note_enc BLOB, created_at TEXT);""")
    app = build_app(tmp_path)
    with app.app_context():
        enc = security.encrypt_field
        conn.execute("INSERT INTO cases VALUES (7, 3, 'Academic', ?, ?, 'High', 'In Progress', NULL, 't0', 't1', 0)",
                     (enc("Legacy title"), enc("Legacy description")))
        conn.execute("INSERT INTO case_messages VALUES (1, 7, 3, 'student', ?, 't2')", (enc("Legacy reply"),))
        conn.commit()
        conn.close()
    result = app.test_cli_runner().invoke(args=["migrate-legacy-cases"])
    assert result.exit_code == 0 and "Migrated 1 case" in result.output
    with app.app_context():
        c = cases_repo.get_case(7)
        assert c["priority"] == "High" and c["priority_rank"] == 1 and security.decrypt_field(c["title_enc"]) == "Legacy title"
        assert security.decrypt_field(c["messages"][0]["body_enc"]) == "Legacy reply"
