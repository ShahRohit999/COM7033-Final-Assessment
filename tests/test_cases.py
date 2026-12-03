"""Integration tests: case CRUD and workflow (create, view, update, archive, delete)."""
import sqlite3

import pytest

from app import cases_repo
from conftest import PW, client_for, make_case, make_user, post, text

CASE = {"category": "Financial", "title": "Hardship fund enquiry", "description": "My loan is delayed and I cannot pay rent this month."}


def raw_cases_bytes(app):
    return open(app.config["CASES_DB"], "rb").read()


def test_student_creates_case_and_sees_it(app, student_client):
    resp = post(student_client, "/cases/new", CASE)
    assert resp.status_code == 302
    page = text(student_client.get(resp.headers["Location"]))
    assert "Hardship fund enquiry" in page and "SR-000001" in page and "New" in page


def test_case_text_is_encrypted_at_rest(app, student_client):
    post(student_client, "/cases/new", {**CASE, "title": "Highly confidential title XYZ", "description": "Secret description ABC about my health."})
    data = raw_cases_bytes(app)
    assert b"Highly confidential title XYZ" not in data and b"Secret description ABC" not in data


def test_invalid_case_is_rejected_and_not_stored(app, student_client):
    for bad in ({**CASE, "category": "Hacking"}, {**CASE, "title": "hi"}, {**CASE, "description": "too short"}):
        assert post(student_client, "/cases/new", bad).status_code == 200
    with app.app_context():
        assert cases_repo.list_cases()[1] == 0


def test_mass_assignment_cannot_set_status_or_assignee(app, student_client, staff):
    post(student_client, "/cases/new", {**CASE, "status": "Closed", "assigned_staff_id": staff["id"], "priority": "Urgent", "is_archived": "1"})
    with app.app_context():
        case = cases_repo.get_case(1)
        assert (case["status"], case["assigned_staff_id"], case["priority"], case["is_archived"]) == ("New", None, "Normal", 0)


def test_list_shows_only_own_cases(app, student, student2, student_client):
    make_case(app, student["id"], "My own case title")
    make_case(app, student2["id"], "Someone elses case title")
    page = text(student_client.get("/cases/"))
    assert "My own case title" in page and "Someone elses case title" not in page


def test_student_can_edit_only_while_new(app, student, student_client, staff_client):
    cid = make_case(app, student["id"])
    assert post(student_client, f"/cases/{cid}/edit", {**CASE}).status_code == 302
    assert "Hardship fund enquiry" in text(student_client.get(f"/cases/{cid}"))
    post(staff_client, f"/cases/{cid}/reply", {"body": "Looking into this now."})  # -> In Progress
    resp = student_client.get(f"/cases/{cid}/edit", follow_redirects=True)
    assert "can no longer be edited" in text(resp)
    assert post(student_client, f"/cases/{cid}/edit", {**CASE, "title": "Tampered title here"}).status_code == 302
    assert "Tampered title here" not in text(student_client.get(f"/cases/{cid}"))


def test_reply_workflow_updates_status(app, student, student_client, staff, staff_client):
    cid = make_case(app, student["id"])
    post(student_client, f"/cases/{cid}/reply", {"body": "Extra detail from me."})
    with app.app_context():
        assert cases_repo.get_case(cid)["status"] == "New"
    post(staff_client, f"/cases/{cid}/reply", {"body": "Hello, can you send evidence?"})
    with app.app_context():
        case = cases_repo.get_case(cid)
        assert case["status"] == "In Progress" and case["assigned_staff_id"] == staff["id"]  # auto-assign
    post(staff_client, f"/cases/{cid}/manage", {"status": "Awaiting Student", "priority": "Normal", "assigned_staff_id": staff["id"]})
    post(student_client, f"/cases/{cid}/reply", {"body": "Evidence attached to email."})
    with app.app_context():
        assert cases_repo.get_case(cid)["status"] == "In Progress"
    page = text(student_client.get(f"/cases/{cid}"))
    assert "Extra detail from me." in page and "send evidence" in page


def test_empty_reply_rejected(app, student, student_client):
    cid = make_case(app, student["id"])
    post(student_client, f"/cases/{cid}/reply", {"body": "   "})
    with app.app_context():
        assert cases_repo.list_messages(cid) == []


def test_withdraw_closes_case_and_blocks_further_replies(app, student, student_client):
    cid = make_case(app, student["id"])
    post(student_client, f"/cases/{cid}/withdraw")
    with app.app_context():
        assert cases_repo.get_case(cid)["status"] == "Closed"
    assert post(student_client, f"/cases/{cid}/reply", {"body": "More info"}).status_code == 403


def test_staff_manage_status_priority_assignment(app, student, staff, staff_client):
    cid = make_case(app, student["id"])
    other = make_user(app, "staff")
    post(staff_client, f"/cases/{cid}/manage", {"status": "In Progress", "priority": "Urgent", "assigned_staff_id": other["id"]})
    with app.app_context():
        c = cases_repo.get_case(cid)
        assert (c["status"], c["priority"], c["assigned_staff_id"]) == ("In Progress", "Urgent", other["id"])
    assert post(staff_client, f"/cases/{cid}/manage", {"status": "Hacked", "priority": "Normal", "assigned_staff_id": ""}).status_code == 400
    assert post(staff_client, f"/cases/{cid}/manage", {"status": "New", "priority": "Normal", "assigned_staff_id": student["id"]}).status_code == 400  # not a staff id
    assert post(staff_client, f"/cases/{cid}/manage", {"status": "New", "priority": "Normal", "assigned_staff_id": "abc"}).status_code == 400


def test_internal_notes_visible_to_staff_only(app, student, student_client, staff_client):
    cid = make_case(app, student["id"])
    post(staff_client, f"/cases/{cid}/note", {"note": "Student seems anxious - follow up CONFIDENTIAL-NOTE"})
    assert "CONFIDENTIAL-NOTE" in text(staff_client.get(f"/cases/{cid}"))
    assert "CONFIDENTIAL-NOTE" not in text(student_client.get(f"/cases/{cid}"))
    assert b"CONFIDENTIAL-NOTE" not in raw_cases_bytes(app)  # encrypted too


def test_archive_requires_closed_and_blocks_changes(app, student, staff_client):
    cid = make_case(app, student["id"])
    post(staff_client, f"/cases/{cid}/archive", {"action": "archive"})
    with app.app_context():
        assert cases_repo.get_case(cid)["is_archived"] == 0
    post(staff_client, f"/cases/{cid}/manage", {"status": "Closed", "priority": "Normal", "assigned_staff_id": ""})
    post(staff_client, f"/cases/{cid}/archive", {"action": "archive"})
    with app.app_context():
        assert cases_repo.get_case(cid)["is_archived"] == 1
    assert post(staff_client, f"/cases/{cid}/reply", {"body": "late reply"}).status_code == 403
    assert "Restore the case" in text(post(staff_client, f"/cases/{cid}/manage", {"status": "New", "priority": "Low", "assigned_staff_id": ""}, follow_redirects=True))
    post(staff_client, f"/cases/{cid}/archive", {"action": "restore"})
    with app.app_context():
        assert cases_repo.get_case(cid)["is_archived"] == 0


def _archived_case_with_content(app, student, staff_client):
    cid = make_case(app, student["id"])
    post(staff_client, f"/cases/{cid}/reply", {"body": "a reply"})
    post(staff_client, f"/cases/{cid}/note", {"note": "a note"})
    post(staff_client, f"/cases/{cid}/manage", {"status": "Closed", "priority": "Normal", "assigned_staff_id": ""})
    post(staff_client, f"/cases/{cid}/archive", {"action": "archive"})
    return cid


def test_admin_purge_requires_archive_confirmation_and_password(app, student, staff_client, admin_client):
    cid = make_case(app, student["id"])
    post(admin_client, f"/admin/cases/{cid}/purge", {"confirm": "DELETE", "password": PW})
    with app.app_context():
        assert cases_repo.get_case(cid) is not None  # not archived -> refused
    cid = _archived_case_with_content(app, student, staff_client)
    post(admin_client, f"/admin/cases/{cid}/purge", {"confirm": "delete", "password": PW})
    post(admin_client, f"/admin/cases/{cid}/purge", {"confirm": "DELETE", "password": "wrong-password"})
    with app.app_context():
        assert cases_repo.get_case(cid) is not None
    assert post(admin_client, f"/admin/cases/{cid}/purge", {"confirm": "DELETE", "password": PW}).status_code == 302
    with app.app_context():
        assert cases_repo.get_case(cid) is None
        assert cases_repo.list_messages(cid) == [] and cases_repo.list_notes(cid) == []  # cascade


def test_purge_is_admin_only(app, student, staff_client):
    cid = _archived_case_with_content(app, student, staff_client)
    assert post(staff_client, f"/admin/cases/{cid}/purge", {"confirm": "DELETE", "password": PW}).status_code == 403


def test_pagination_and_filters_are_robust(app, student, staff_client):
    for i in range(20):
        make_case(app, student["id"], f"Case number {i:02d}", category="Wellbeing" if i % 2 else "Academic")
    assert text(staff_client.get("/cases/?page=2")).count("SR-0000") == 5
    assert staff_client.get("/cases/?page=abc").status_code == 200
    assert staff_client.get("/cases/?page=-5").status_code == 200
    assert staff_client.get("/cases/?page=999999").status_code == 200
    page = text(staff_client.get("/cases/?category=Wellbeing"))
    assert page.count("SR-0000") + page.count("SR-0001") + page.count("SR-0002") == 10


@pytest.mark.parametrize("case_id", [0, 99999])
def test_missing_case_is_404(student_client, case_id):
    assert student_client.get(f"/cases/{case_id}").status_code == 404
