"""Integration tests: RBAC and object-level access control (STRIDE: Elevation of Privilege / Information Disclosure)."""
import pytest

from app import users_repo
from conftest import PW, client_for, make_case, make_user, post, text

ADMIN_URLS = ["/admin/users", "/admin/users/new", "/admin/audit", "/admin/audit/verify"]
PROTECTED = ["/dashboard", "/cases/", "/cases/new", "/account/password"] + ADMIN_URLS


@pytest.mark.parametrize("url", PROTECTED)
def test_anonymous_users_are_redirected_to_login(app, url):
    resp = app.test_client().get(url)
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]


@pytest.mark.parametrize("url", ADMIN_URLS)
def test_non_admins_cannot_reach_admin_area(student_client, staff_client, url):
    assert student_client.get(url).status_code == 403
    assert staff_client.get(url).status_code == 403


def test_student_cannot_use_staff_actions(app, student, student_client):
    cid = make_case(app, student["id"])
    for url, data in [(f"/cases/{cid}/manage", {"status": "Closed", "priority": "Low", "assigned_staff_id": ""}),
                      (f"/cases/{cid}/note", {"note": "sneaky"}), (f"/cases/{cid}/archive", {"action": "archive"}),
                      (f"/admin/cases/{cid}/purge", {"confirm": "DELETE", "password": PW}),
                      ("/admin/users/1/role", {"role": "admin"})]:
        assert post(student_client, url, data).status_code == 403, url


def test_student_cannot_access_another_students_case(app, student, student2, student_client):
    other = make_case(app, student2["id"], "Other students private matter")
    assert student_client.get(f"/cases/{other}").status_code == 404  # 404, not 403: no enumeration
    for suffix, data in [("reply", {"body": "x"}), ("withdraw", {}), ("edit", {"category": "Other", "title": "Hijacked", "description": "h" * 30})]:
        assert post(student_client, f"/cases/{other}/{suffix}", data).status_code == 404
    assert student_client.get(f"/cases/{other}/edit").status_code == 404
    assert "Other students private matter" not in text(student_client.get("/cases/"))


def test_staff_can_view_any_case_but_students_cannot_see_staff_ui(app, student, student_client, staff_client):
    cid = make_case(app, student["id"])
    assert staff_client.get(f"/cases/{cid}").status_code == 200
    own_view = text(student_client.get(f"/cases/{cid}"))
    assert "Internal notes" not in own_view and "Manage case" not in own_view and "Priority" not in own_view


def test_admin_can_read_and_fully_manage_request_content(app, student, staff, admin_client):
    """Admins (like staff) read, reply to, annotate and update student requests; every view is audited."""
    cid = make_case(app, student["id"], "SECRET-TITLE-123", "SECRET-DESCRIPTION-456 which admins may read.")
    page = text(admin_client.get(f"/cases/{cid}"))
    assert "SECRET-TITLE-123" in page and "SECRET-DESCRIPTION-456" in page
    assert "SECRET-TITLE-123" in text(admin_client.get("/cases/"))
    assert post(admin_client, f"/cases/{cid}/reply", {"body": "admin reply"}).status_code == 302
    assert post(admin_client, f"/cases/{cid}/note", {"note": "admin note"}).status_code == 302
    assert post(admin_client, f"/cases/{cid}/manage",
                {"status": "In Progress", "priority": "High", "assigned_staff_id": staff["id"]}).status_code == 302
    page = text(admin_client.get(f"/cases/{cid}"))
    assert "admin reply" in page and "admin note" in page and "In Progress" in page


def test_admin_cannot_disable_or_demote_self(app, admin, admin_client):
    post(admin_client, f"/admin/users/{admin['id']}/active", {"active": "0"})
    post(admin_client, f"/admin/users/{admin['id']}/role", {"role": "student"})
    with app.app_context():
        u = users_repo.get_user(admin["id"])
        assert u["is_active"] == 1 and u["role"] == "admin"


def test_role_change_takes_effect_immediately(app, staff, staff_client, admin_client):
    assert staff_client.get("/cases/").status_code == 200
    post(admin_client, f"/admin/users/{staff['id']}/role", {"role": "student"})
    assert staff_client.get("/cases/").status_code == 302  # old session invalidated
    c = client_for(app, staff)
    assert c.get("/admin/users").status_code == 403 and c.get("/cases/new").status_code == 200


def test_disabling_user_ends_their_session(app, student, student_client, admin_client):
    post(admin_client, f"/admin/users/{student['id']}/active", {"active": "0"})
    assert student_client.get("/dashboard").status_code == 302
    assert "unavailable" in text(post(app.test_client(), "/login", {"email": student["email"], "password": PW}))


def test_admin_creates_staff_with_one_time_password(app, admin_client):
    resp = post(admin_client, "/admin/users/new", {"full_name": "New Staffer", "email": "newstaff@example.test", "role": "staff"})
    assert resp.status_code == 200 and "Temporary password" in text(resp)
    with app.app_context():
        user = users_repo.get_by_email("newstaff@example.test")
        assert user["role"] == "staff" and user["must_change_password"] == 1
    import re
    temp = re.search(r'<code class="pw">([^<]+)</code>', text(resp)).group(1)
    c = app.test_client()
    assert post(c, "/login", {"email": "newstaff@example.test", "password": temp}).status_code == 302
    assert "/account/password" in c.get("/dashboard").headers["Location"]  # forced change


def test_admin_user_form_validation_and_duplicates(app, admin_client):
    assert post(admin_client, "/admin/users/new", {"full_name": "X", "email": "bad", "role": "king"}).status_code == 200
    post(admin_client, "/admin/users/new", {"full_name": "Dup Person", "email": "dup@example.test", "role": "staff"})
    assert "already exists" in text(post(admin_client, "/admin/users/new", {"full_name": "Dup Person", "email": "dup@example.test", "role": "staff"}))


def test_admin_user_pages_and_unknown_user(admin_client, student):
    assert admin_client.get("/admin/users?role=student").status_code == 200
    assert admin_client.get("/admin/users?role=' OR 1=1--").status_code == 200  # ignored, not injected
    assert student["email"] in text(admin_client.get(f"/admin/users/{student['id']}"))
    assert admin_client.get("/admin/users/9999").status_code == 404
