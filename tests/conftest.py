"""Shared fixtures and helpers. Every test gets a fresh app with three empty temporary databases."""
import re
import secrets
import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import cases_repo, create_app, security, users_repo  # noqa: E402

PW = "Correct-Horse-Battery-9"


def build_app(tmp_path, **overrides):
    config = {
        "TESTING": True, "SECRET_KEY": "test-secret-key",
        "FIELD_ENCRYPTION_KEYS": Fernet.generate_key().decode(), "AUDIT_HMAC_KEY": "test-audit-key",
        "USERS_DB": str(tmp_path / "users.db"), "CASES_DB": str(tmp_path / "cases.db"),
        "AUDIT_DB": str(tmp_path / "audit.db"),
        "RATELIMIT_ENABLED": False, "MAX_FAILED_LOGINS": 3, "SESSION_COOKIE_SECURE": False,
    }
    config.update(overrides)
    return create_app(config)


@pytest.fixture
def app(tmp_path):
    return build_app(tmp_path)


def make_user(app, role="student", email=None, name=None, password=PW, **kw):
    """Insert a user directly (fast path for arrange steps)."""
    n = secrets.token_hex(3)
    email = email or f"{role}-{n}@example.test"
    name = name or f"Test {role.title()} {n}"
    if role == "student":
        kw.setdefault("student_id", "S" + secrets.token_hex(3).upper())
        kw.setdefault("course", "BSc Testing")
    with app.app_context():
        uid = users_repo.create_user(email=email, full_name=name, role=role,
                                     password_hash=security.hash_password(password), **kw)
    return {"id": uid, "email": email, "name": name, "password": password, "role": role}


def make_case(app, student_id, title="Need help with coursework", description="I would like some help with my coursework deadlines please.",
              category="Academic"):
    with app.app_context():
        return cases_repo.create_case(student_id, category, security.encrypt_field(title), security.encrypt_field(description))


def csrf(client):
    """Return the session's CSRF token (creating one exactly as the app would if absent)."""
    with client.session_transaction() as s:
        if "_csrf" not in s:
            s["_csrf"] = secrets.token_urlsafe(32)
        return s["_csrf"]


def post(client, url, data=None, **kw):
    payload = dict(data or {})
    payload.setdefault("csrf_token", csrf(client))
    return client.post(url, data=payload, **kw)


def login(client, email, password=PW):
    return post(client, "/login", {"email": email, "password": password})


def client_for(app, user):
    client = app.test_client()
    resp = login(client, user["email"], user["password"])
    assert resp.status_code == 302, "fixture login failed"
    return client


def text(resp):
    return resp.get_data(as_text=True)


@pytest.fixture
def student(app):
    return make_user(app, "student")


@pytest.fixture
def student2(app):
    return make_user(app, "student")


@pytest.fixture
def staff(app):
    return make_user(app, "staff")


@pytest.fixture
def admin(app):
    return make_user(app, "admin")


@pytest.fixture
def student_client(app, student):
    return client_for(app, student)


@pytest.fixture
def staff_client(app, staff):
    return client_for(app, staff)


@pytest.fixture
def admin_client(app, admin):
    return client_for(app, admin)
