"""Demo mode: every role can sign in on a fresh install, and it can never leak into production."""
import re

import pytest

from app.cli import DEMO, seed_demo_command, seed_demo_data
from conftest import build_app


def _login(app, email, password):
    c = app.test_client()
    token = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/login").get_data(as_text=True)).group(1)
    return c, c.post("/login", data={"email": email, "password": password, "csrf_token": token})


def test_seed_creates_a_working_login_for_every_role(tmp_path):
    app = build_app(tmp_path, DEMO_MODE=True)
    with app.app_context():
        seed_demo_data()
    for role, email, _name, _sid, _course, pw in DEMO:
        client, resp = _login(app, email, pw)
        assert resp.status_code == 302, f"{role} {email} could not sign in"
        assert client.get("/dashboard").status_code == 200


def test_seeding_is_idempotent(tmp_path):
    app = build_app(tmp_path, DEMO_MODE=True)
    with app.app_context():
        seed_demo_data()
        seed_demo_data()
    runner = app.test_cli_runner()
    assert runner.invoke(seed_demo_command).exit_code == 0
    client, _ = _login(app, "admin@example.test", "Demo-Admin-Pass-1!")
    assert client.get("/cases/?scope=all").status_code in (200, 302, 403)  # no duplicate-key crash


def test_login_page_lists_demo_accounts_only_in_demo_mode(tmp_path):
    app = build_app(tmp_path, DEMO_MODE=True)
    with app.app_context():
        seed_demo_data()
    page = app.test_client().get("/login").get_data(as_text=True)
    assert "Demo accounts" in page and "admin@example.test" in page and "staff2@example.test" in page


def test_login_page_hides_demo_accounts_when_demo_mode_off(tmp_path):
    app = build_app(tmp_path, DEMO_MODE=False)
    with app.app_context():
        seed_demo_data()
    page = app.test_client().get("/login").get_data(as_text=True)
    assert "Demo accounts" not in page and "Demo-Admin-Pass" not in page


def test_demo_panel_disappears_when_account_is_removed(tmp_path):
    app = build_app(tmp_path, DEMO_MODE=True)
    page = app.test_client().get("/login").get_data(as_text=True)  # nothing seeded
    assert "Demo accounts" not in page


def test_demo_mode_is_off_in_production(monkeypatch, tmp_path):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("SSC_DEMO", raising=False)
    app = build_app(tmp_path, SECRET_KEY="x" * 40, AUDIT_HMAC_KEY="y" * 40, ALLOW_LOCAL_STORE=True)
    assert app.config["DEMO_MODE"] is False


def test_home_page_has_sign_in_entry_for_every_role(tmp_path):
    app = build_app(tmp_path)
    page = app.test_client().get("/").get_data(as_text=True)
    for label in ("Student sign in", "Staff sign in", "Admin sign in"):
        assert label in page
    assert "as=staff" in page and "as=admin" in page


def test_login_portal_heading_is_allow_listed(tmp_path):
    c = build_app(tmp_path).test_client()
    assert "Staff sign in" in c.get("/login?as=staff").get_data(as_text=True)
    assert "Administrator sign in" in c.get("/login?as=admin").get_data(as_text=True)
    evil = c.get("/login?as=<script>alert(1)</script>").get_data(as_text=True)
    assert "<script>alert(1)" not in evil and "Sign in" in evil
