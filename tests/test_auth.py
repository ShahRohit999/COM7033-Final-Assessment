"""Integration tests: registration, login, lockout, sessions, CSRF, password change (STRIDE: Spoofing/Repudiation)."""
import time

from app import users_repo
from app.auth import GENERIC_LOGIN_ERROR
from conftest import PW, client_for, csrf, login, make_user, post, text

REG = {"full_name": "Jamie Student", "email": "jamie@example.test", "student_id": "S2000001",
       "course": "BSc Computing", "password": PW, "password_confirm": PW}


def test_register_creates_hashed_student_account(app):
    client = app.test_client()
    resp = post(client, "/register", REG)
    assert resp.status_code == 302
    with app.app_context():
        user = users_repo.get_by_email("jamie@example.test")
        assert user["role"] == "student" and user["password_hash"].startswith("scrypt:") and PW not in user["password_hash"]


def test_register_cannot_choose_role(app):
    """Mass-assignment attempt: extra 'role' field must be ignored."""
    client = app.test_client()
    post(client, "/register", {**REG, "role": "admin"})
    with app.app_context():
        assert users_repo.get_by_email("jamie@example.test")["role"] == "student"


def test_register_rejects_weak_password_and_duplicates_generically(app):
    client = app.test_client()
    assert "too common" in text(post(client, "/register", {**REG, "password": "password1234", "password_confirm": "password1234"}))
    assert post(client, "/register", REG).status_code == 302
    dup = post(app.test_client(), "/register", REG)
    assert dup.status_code == 200 and "could not create an account" in text(dup)
    assert "already exists" not in text(dup)  # no account enumeration
    with app.app_context():
        assert users_repo.list_users()[1] == 1


def test_login_success_sets_secure_cookie_flags(app, student):
    client = app.test_client()
    resp = login(client, student["email"], student["password"])
    assert resp.status_code == 302 and resp.headers["Location"].endswith("/dashboard")
    cookie = resp.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_login_failures_are_indistinguishable(app, student):
    client = app.test_client()
    wrong_pw = text(login(client, student["email"], "totally-wrong-password"))
    unknown = text(login(client, "nobody@example.test", "totally-wrong-password"))
    assert GENERIC_LOGIN_ERROR in wrong_pw and GENERIC_LOGIN_ERROR in unknown
    assert "locked" not in wrong_pw.lower().replace("unavailable", "")


def test_account_lockout_after_repeated_failures(app, student):
    client = app.test_client()
    for _ in range(3):
        login(client, student["email"], "bad-password-attempt")
    resp = login(client, student["email"], student["password"])  # correct password, but locked
    assert resp.status_code == 200 and GENERIC_LOGIN_ERROR in text(resp)
    with app.app_context():
        assert users_repo.is_locked(users_repo.get_by_email(student["email"]))


def test_lockout_expires(app, student):
    client = app.test_client()
    for _ in range(3):
        login(client, student["email"], "bad-password-attempt")
    with app.app_context():
        with users_repo._db() as db:
            db.execute("UPDATE users SET locked_until = '2000-01-01T00:00:00+00:00' WHERE id = ?", (student["id"],))
    assert login(client, student["email"], student["password"]).status_code == 302


def test_logout_requires_post_and_destroys_session(app, student):
    client = client_for(app, student)
    assert client.get("/logout").status_code == 405
    assert post(client, "/logout").status_code == 302
    assert client.get("/dashboard").status_code == 302  # back to login


def test_session_is_regenerated_on_login(app, student):
    """Session fixation: anything planted pre-login must not survive authentication."""
    client = app.test_client()
    with client.session_transaction() as s:
        s["planted"] = "attacker-value"
    login(client, student["email"], student["password"])
    with client.session_transaction() as s:
        assert "planted" not in s and s["uid"] == student["id"]


def test_idle_and_absolute_session_timeouts(app, student):
    client = client_for(app, student)
    with client.session_transaction() as s:
        s["last_seen"] = time.time() - 60 * 60  # idle for an hour
    assert client.get("/dashboard").status_code == 302
    client = client_for(app, student)
    with client.session_transaction() as s:
        s["issued"] = time.time() - 9 * 3600  # older than 8h absolute limit
    assert client.get("/dashboard").status_code == 302


def test_disabled_account_loses_session_immediately(app, student):
    client = client_for(app, student)
    assert client.get("/dashboard").status_code == 200
    with app.app_context():
        users_repo.set_active(student["id"], False)
    assert client.get("/dashboard").status_code == 302


def test_password_change_invalidates_other_sessions(app, student):
    a, b = client_for(app, student), client_for(app, student)
    resp = post(a, "/account/password", {"current_password": PW, "new_password": "Brand-New-Passphrase-42", "new_password_confirm": "Brand-New-Passphrase-42"})
    assert resp.status_code == 302
    assert a.get("/dashboard").status_code == 200  # current session survives (re-issued)
    assert b.get("/dashboard").status_code == 302  # other device is signed out
    assert login(app.test_client(), student["email"], "Brand-New-Passphrase-42").status_code == 302


def test_password_change_validations(app, student):
    c = client_for(app, student)
    body = text(post(c, "/account/password", {"current_password": "wrong", "new_password": "password1234", "new_password_confirm": "nope"}))
    assert "current password is incorrect" in body and "do not match" in body and "too common" in body


def test_forced_password_change_blocks_other_pages(app):
    user = make_user(app, "staff", must_change_password=True)
    c = client_for(app, user)
    resp = c.get("/cases/")
    assert resp.status_code == 302 and "/account/password" in resp.headers["Location"]
    post(c, "/account/password", {"current_password": PW, "new_password": "Another-Strong-Pass-77", "new_password_confirm": "Another-Strong-Pass-77"})
    assert c.get("/cases/").status_code == 200


def test_csrf_required_on_all_posts(app, student):
    client = app.test_client()
    assert client.post("/login", data={"email": student["email"], "password": PW}).status_code == 400
    assert client.post("/login", data={"email": student["email"], "password": PW, "csrf_token": "forged"}).status_code == 400
    c = client_for(app, student)
    assert c.post("/logout", data={}).status_code == 400
    assert c.post("/cases/new", data={"csrf_token": "x" * 43, "category": "Other", "title": "Hello there", "description": "d" * 30}).status_code == 400
    assert c.get("/dashboard").status_code == 200  # still signed in


def test_real_pages_embed_csrf_token(app):
    html = text(app.test_client().get("/login"))
    assert 'name="csrf_token"' in html


def test_login_ignores_open_redirect_parameter(app, student):
    client = app.test_client()
    resp = post(client, "/login?next=http://evil.example", {"email": student["email"], "password": PW})
    assert resp.headers["Location"].endswith("/dashboard")
