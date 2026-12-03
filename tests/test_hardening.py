"""Tests: injection, XSS, headers, error handling, rate limiting, deployment guard-rails."""
import pytest

from app import cases_repo, create_app
from conftest import PW, build_app, client_for, make_case, make_user, post, text


def test_security_headers_present(app, student_client):
    resp = student_client.get("/dashboard")
    h = resp.headers
    assert "default-src 'self'" in h["Content-Security-Policy"] and "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert h["X-Content-Type-Options"] == "nosniff" and h["X-Frame-Options"] == "DENY"
    assert h["Referrer-Policy"] == "no-referrer" and h["Cache-Control"] == "no-store"


def test_no_inline_scripts_or_styles_in_pages(app, student, student_client, staff_client, admin_client):
    """The strict CSP would block them, so templates must not rely on them."""
    cid = make_case(app, student["id"])
    for client, url in [(student_client, f"/cases/{cid}"), (staff_client, f"/cases/{cid}"), (admin_client, "/admin/users"),
                        (student_client, "/cases/new"), (app.test_client(), "/login")]:
        html = text(client.get(url)).lower()
        assert "<script" not in html and " style=" not in html and "<style" not in html, url


def test_stored_xss_is_escaped_everywhere(app, student, student_client, staff_client):
    payload = '<script>alert("xss")</script><img src=x onerror=alert(1)>'
    post(student_client, "/cases/new", {"category": "Other", "title": "Title " + payload, "description": "Description " + payload + " padding"})
    post(student_client, "/cases/1/reply", {"body": payload})
    post(staff_client, "/cases/1/note", {"note": payload})
    for client in (student_client, staff_client):
        for url in ("/cases/1", "/cases/", "/dashboard"):
            html = text(client.get(url))
            assert "<script>alert" not in html and "<img src=x" not in html, url
    assert "&lt;script&gt;" in text(staff_client.get("/cases/1"))


def test_reflected_input_is_escaped(app):
    html = text(post(app.test_client(), "/login", {"email": '"><script>alert(1)</script>', "password": "x"}))
    assert "<script>alert" not in html


def test_sql_injection_payloads_are_inert(app, student, student_client, staff_client):
    c = app.test_client()
    for payload in ("' OR '1'='1", "admin@example.test'--", "x'; DROP TABLE users;--"):
        assert post(c, "/login", {"email": payload, "password": payload}).status_code == 200
    assert student_client.get("/cases/?status=' OR 1=1--&category=Academic'; DROP TABLE cases;--").status_code == 200
    assert staff_client.get("/cases/?assigned=1 OR 1=1&page=1;DROP TABLE cases").status_code == 200
    post(student_client, "/cases/new", {"category": "Other", "title": "Robert'); DROP TABLE cases;--", "description": "Little Bobby Tables says hello here."})
    with app.app_context():
        assert cases_repo.list_cases()[1] == 1  # table intact, row stored literally
    assert "Robert&#39;); DROP TABLE cases;--" in text(student_client.get("/cases/1"))


def test_oversized_request_rejected(student_client):
    resp = post(student_client, "/cases/new", {"category": "Other", "title": "x" * 70000, "description": "y"})
    assert resp.status_code == 413


def test_oversized_fields_rejected_by_validation(student_client):
    assert post(student_client, "/cases/new", {"category": "Other", "title": "Valid title", "description": "z" * 6000}).status_code == 200


def test_passwords_never_stored_in_clear(app, student):
    assert PW.encode() not in open(app.config["USERS_DB"], "rb").read()


def test_error_pages_do_not_leak_internals(app, student, monkeypatch):
    app.config["PROPAGATE_EXCEPTIONS"] = False
    client = client_for(app, student)
    html = text(client.get("/definitely-missing"))
    assert "Traceback" not in html and "Not found" in html

    def boom(**_kw):
        raise RuntimeError("SECRET-INTERNAL-DETAIL")
    monkeypatch.setattr(cases_repo, "list_cases", boom)
    resp = client.get("/cases/")
    assert resp.status_code == 500 and "SECRET-INTERNAL-DETAIL" not in text(resp) and "Traceback" not in text(resp)


def test_rate_limit_on_login_returns_429(tmp_path):
    app = build_app(tmp_path, RATELIMIT_ENABLED=True, RATE_LIMITS={"login": (3, 60), "register": (5, 60), "password": (5, 60), "write": (5, 60), "admin_action": (5, 60)})
    user = make_user(app, "student")
    c = app.test_client()
    codes = [post(c, "/login", {"email": user["email"], "password": "bad-pass-attempt"}).status_code for _ in range(5)]
    assert codes[:3] == [200, 200, 200] and codes[3:] == [429, 429]
    resp = post(c, "/login", {"email": user["email"], "password": PW})
    assert resp.status_code == 429 and int(resp.headers["Retry-After"]) > 0


def test_rate_limit_on_case_creation_is_per_user(tmp_path):
    app = build_app(tmp_path, RATELIMIT_ENABLED=True, RATE_LIMITS={"login": (50, 60), "register": (5, 60), "password": (5, 60), "write": (2, 60), "admin_action": (5, 60)})
    a, b = make_user(app, "student"), make_user(app, "student")
    ca, cb = client_for(app, a), client_for(app, b)
    case = {"category": "Other", "title": "Rate limit test", "description": "Checking that throttling works per user."}
    assert [post(ca, "/cases/new", case).status_code for _ in range(3)] == [302, 302, 429]
    assert post(cb, "/cases/new", case).status_code == 302  # another user is unaffected


def test_production_requires_secrets(tmp_path, monkeypatch):
    for name in ("SECRET_KEY", "FIELD_ENCRYPTION_KEYS", "AUDIT_HMAC_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(RuntimeError, match="Missing required secrets"):
        create_app({"USERS_DB": str(tmp_path / "u.db"), "CASES_DB": str(tmp_path / "c.db"), "AUDIT_DB": str(tmp_path / "a.db")})


def test_production_cookie_and_hsts_settings(tmp_path):
    app = build_app(tmp_path, SESSION_COOKIE_SECURE=True)
    user = make_user(app, "student")
    resp = post(app.test_client(), "/login", {"email": user["email"], "password": PW})
    cookie = resp.headers["Set-Cookie"]
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie
    assert "max-age=31536000" in resp.headers["Strict-Transport-Security"]


def test_database_files_are_owner_only(app):
    import os
    import stat
    for key in ("USERS_DB", "CASES_DB", "AUDIT_DB"):
        assert stat.S_IMODE(os.stat(app.config[key]).st_mode) == 0o600


def test_separate_databases_hold_separate_data(app, student, student_client):
    """Blast-radius check: case text is not in the users DB, credentials are not in the cases DB."""
    post(student_client, "/cases/new", {"category": "Other", "title": "Separation check title", "description": "Separation check description text."})
    users_blob, cases_blob = open(app.config["USERS_DB"], "rb").read(), open(app.config["CASES_DB"], "rb").read()
    assert b"scrypt:" in users_blob and b"scrypt:" not in cases_blob
    assert student["email"].encode() in users_blob and student["email"].encode() not in cases_blob
