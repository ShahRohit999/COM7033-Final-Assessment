"""Document-store contract: identical behaviour from the embedded store, MongoStore (via the in-memory
double) and - when TEST_MONGODB_URI is set - a real MongoDB server."""
import os
import re

import pytest

from app import cases_repo, security
from app.docstore import LocalStore, MongoStore, StoreUnavailable, build_store
from conftest import PW, build_app, client_for, make_user, post, text
from fake_pymongo import FakeClient


def _backends(tmp_path):
    yield "local", LocalStore(tmp_path / "docs.db")
    yield "mongo-double", MongoStore(FakeClient(), "ssc_test")
    uri = os.environ.get("TEST_MONGODB_URI")
    if uri:
        from pymongo import MongoClient
        client = MongoClient(uri, serverSelectionTimeoutMS=3000)
        client.drop_database("ssc_contract_test")
        yield "real-mongodb", MongoStore(client, "ssc_contract_test")


@pytest.fixture(params=["local", "mongo-double", "real-mongodb"])
def store(request, tmp_path):
    for name, s in _backends(tmp_path):
        if name == request.param:
            if hasattr(s, "ensure_indexes"):
                s.ensure_indexes()
            return s
    pytest.skip("set TEST_MONGODB_URI to run against a real MongoDB server")


def doc(**kw):
    base = {"student_user_id": 1, "category": "Academic", "status": "New", "priority_rank": 2, "assigned_staff_id": None,
            "decision": "Pending", "is_archived": False, "updated_at": "2026-01-01T00:00:00+00:00", "messages": [], "notes": []}
    base.update(kw)
    return base


def test_insert_assigns_increasing_ids_and_get_round_trips_bytes(store):
    a = store.insert(doc(title_enc=b"\x00\xffcipher"))
    b = store.insert(doc())
    assert b > a
    got = store.get(a)
    assert got["id"] == a and got["title_enc"] == b"\x00\xffcipher"
    assert store.get(99999) is None


def test_update_set_and_push_are_atomic_operations(store):
    cid = store.insert(doc())
    assert store.update(cid, set={"status": "Closed"}, push={"messages": {"body_enc": b"hi"}})
    store.update(cid, push={"messages": {"body_enc": b"again"}})
    got = store.get(cid)
    assert got["status"] == "Closed" and [m["body_enc"] for m in got["messages"]] == [b"hi", b"again"]
    assert store.update(424242, set={"status": "x"}) is False


def test_find_filters_null_ne_sort_skip_limit(store):
    ids = [store.insert(doc(student_user_id=1, assigned_staff_id=None, status="New", priority_rank=3,
                            updated_at="2026-01-01T00:00:01+00:00")),
           store.insert(doc(student_user_id=1, assigned_staff_id=7, status="Closed", priority_rank=0,
                            updated_at="2026-01-01T00:00:02+00:00")),
           store.insert(doc(student_user_id=2, assigned_staff_id=None, status="New", priority_rank=0,
                            updated_at="2026-01-01T00:00:03+00:00"))]
    assert store.count({"student_user_id": 1}) == 2
    assert [d["id"] for d in store.find({"assigned_staff_id": None}, [("id", 1)], 0, 10)] == [ids[0], ids[2]]
    assert [d["id"] for d in store.find({"status": {"$ne": "Closed"}}, [("id", 1)], 0, 10)] == [ids[0], ids[2]]
    # priority (asc) then most recently updated first
    assert [d["id"] for d in store.find({}, [("priority_rank", 1), ("updated_at", -1)], 0, 10)] == [ids[2], ids[1], ids[0]]
    assert [d["id"] for d in store.find({}, [("id", 1)], 1, 1)] == [ids[1]]
    assert store.count({"is_archived": False, "status": "New"}) == 2


def test_delete_and_import_keep_ids_and_counter(store):
    cid = store.insert(doc())
    assert store.delete(cid) and store.get(cid) is None and store.delete(cid) is False
    store.import_doc({**doc(), "id": 500})
    assert store.get(500)["id"] == 500
    assert store.insert(doc()) > 500  # counter moved past the imported id


def test_mongo_store_creates_indexes_and_translates_driver_errors():
    client = FakeClient()
    s = MongoStore(client, "ssc")
    s.ensure_indexes()
    assert any(k == "id" and kw.get("unique") for k, kw in client["ssc"]["cases"].indexes)
    client.down = True
    with pytest.raises(StoreUnavailable):
        s.get(1)
    with pytest.raises(StoreUnavailable):
        s.ping()


# ---------------------------------------------------------------- selection of the back-end
def test_build_store_selects_mongodb_when_a_client_is_configured(tmp_path):
    app = build_app(tmp_path, MONGODB_CLIENT=FakeClient())
    assert app.extensions["case_store"].kind == "mongodb"
    other = tmp_path / "other"
    other.mkdir()
    assert build_app(other).extensions["case_store"].kind == "local"


def test_production_requires_mongodb(tmp_path):
    with pytest.raises(RuntimeError, match="MongoDB"):
        build_app(tmp_path, APP_ENV="production")
    assert build_app(tmp_path, APP_ENV="production", MONGODB_CLIENT=FakeClient()).extensions["case_store"].kind == "mongodb"


def test_unreachable_mongodb_stops_startup_with_a_clear_error(tmp_path):
    client = FakeClient()
    client.down = True
    with pytest.raises(RuntimeError, match="Cannot reach MongoDB"):
        build_app(tmp_path, MONGODB_CLIENT=client)


def test_uri_without_driver_gives_a_helpful_error(tmp_path, monkeypatch):
    import builtins
    real_import = builtins.__import__

    def fake_import(name, *a, **k):
        if name == "pymongo":
            raise ImportError("no pymongo")
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(RuntimeError, match="pymongo"):
        build_app(tmp_path, MONGODB_URI="mongodb://localhost:27017")


# ---------------------------------------------------------------- whole application on the MongoDB code path
def test_full_request_flow_runs_on_mongodb_and_only_ciphertext_is_stored(tmp_path):
    client = FakeClient()
    app = build_app(tmp_path, MONGODB_CLIENT=client)
    stu, staff = make_user(app, "student"), make_user(app, "staff")
    sc, tc = client_for(app, stu), client_for(app, staff)
    resp = post(sc, "/cases/new", {"category": "Wellbeing", "title": "PLAIN-TITLE-XYZ",
                                   "description": "PLAIN-DESCRIPTION-XYZ is how I have been feeling lately."})
    cid = int(resp.headers["Location"].rsplit("/", 1)[1])
    post(tc, f"/cases/{cid}/reply", {"body": "PLAIN-REPLY-XYZ"})
    post(tc, f"/cases/{cid}/note", {"note": "PLAIN-NOTE-XYZ"})
    page = text(sc.get(f"/cases/{cid}"))
    assert "PLAIN-TITLE-XYZ" in page and "PLAIN-REPLY-XYZ" in page and "PLAIN-NOTE-XYZ" not in page
    stored = repr(client["student_support"]["cases"].docs)
    for secret in ("PLAIN-TITLE", "PLAIN-DESCRIPTION", "PLAIN-REPLY", "PLAIN-NOTE"):
        assert secret not in stored, "plaintext reached the document database"
    assert cases_repo.__name__  # module imported
    with app.app_context():
        assert cases_repo.store().kind == "mongodb"


def test_database_outage_shows_a_503_page_not_a_stack_trace(tmp_path):
    client = FakeClient()
    app = build_app(tmp_path, MONGODB_CLIENT=client)
    staff = make_user(app, "staff")
    tc = client_for(app, staff)
    client.down = True
    resp = tc.get("/cases/")
    assert resp.status_code == 503 and "not reachable" in text(resp) and "Traceback" not in text(resp)
