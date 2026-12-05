"""NoSQL (operator) injection: request data must never be able to alter the shape of a MongoDB query."""
import pytest

from conftest import build_app, client_for, make_case, make_user, post, text
from fake_pymongo import FakeClient

INJECTIONS = ['status={"$ne":"x"}', "status[$ne]=New", "category[$regex]=.*", 'assigned={"$gt":""}',
              "decision[$ne]=Pending", "student_user_id[$ne]=0", "student_user_id=1&student_user_id=2",
              "archived[$ne]=0", "page[$gt]=1", "q[$ne]=x"]


@pytest.fixture(params=["local", "mongodb"])
def backend_app(request, tmp_path):
    extra = {"MONGODB_CLIENT": FakeClient()} if request.param == "mongodb" else {}
    return build_app(tmp_path, **extra)


def rows(resp):
    import re
    return len(set(re.findall(r'href="/cases/(\d+)"', text(resp))))


def test_operator_injection_in_list_filters_is_ignored(backend_app):
    app = backend_app
    s1, s2, staff = make_user(app, "student"), make_user(app, "student"), make_user(app, "staff")
    make_case(app, s1["id"])
    make_case(app, s2["id"])
    tc, sc = client_for(app, staff), client_for(app, s1)
    baseline_staff, baseline_student = rows(tc.get("/cases/")), rows(sc.get("/cases/"))
    assert baseline_staff == 2 and baseline_student == 1
    for qs in INJECTIONS:
        assert rows(tc.get("/cases/?" + qs)) == baseline_staff, qs
        resp = sc.get("/cases/?" + qs)
        assert resp.status_code == 200 and rows(resp) == baseline_student, qs  # student still sees only their own


def test_operator_injection_in_form_fields_is_rejected(backend_app):
    app = backend_app
    s1, staff = make_user(app, "student"), make_user(app, "staff")
    cid = make_case(app, s1["id"])
    tc = client_for(app, staff)
    for bad in ('{"$ne": null}', "$where", "1; drop", "[1]"):
        assert post(tc, f"/cases/{cid}/manage", {"status": "New", "priority": "Normal", "assigned_staff_id": bad}).status_code == 400
    assert post(tc, f"/cases/{cid}/manage", {"status": {"$ne": "x"}, "priority": "Normal"}).status_code == 400
    assert post(tc, f"/cases/{cid}/decision", {"decision": '{"$ne":"x"}', "reason": "reasonable reason"}).status_code == 400


def test_case_id_in_url_must_be_an_integer(backend_app):
    staff = make_user(backend_app, "staff")
    tc = client_for(backend_app, staff)
    for bad in ('{"$ne":1}', "1.5", "abc", "-1"):
        assert tc.get("/cases/" + bad).status_code == 404
