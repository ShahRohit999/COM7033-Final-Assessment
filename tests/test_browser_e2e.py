"""True browser end-to-end test (Playwright + Chromium) against a live server.

Drives the real UI for all three roles. Any console error (which includes Content-Security-Policy
violations) fails the test, proving the strict CSP does not break the interface.
Set SSC_SCREENSHOTS=1 to save screenshots into docs/screenshots/.
Skipped automatically if Playwright/Chromium is not installed.
"""
import os
import threading
from pathlib import Path

import pytest
from werkzeug.serving import make_server

from conftest import PW, build_app, make_user

sync_api = pytest.importorskip("playwright.sync_api")

SHOTS = Path(__file__).resolve().parent.parent / "docs" / "screenshots"


@pytest.fixture
def live(tmp_path):
    app = build_app(tmp_path)
    server = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield app, f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


@pytest.fixture
def browser():
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as exc:  # browser binary missing
            pytest.skip(f"Chromium unavailable: {exc}")
        yield b
        b.close()


def _page(browser, errors):
    page = browser.new_page(viewport={"width": 1180, "height": 800})
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    return page


def _login(page, base, email, password=PW):
    page.goto(f"{base}/login")
    page.fill("#email", email)
    page.fill("#password", password)
    page.click("main form button[type=submit]")


def _shot(page, name):
    if os.environ.get("SSC_SCREENSHOTS") == "1":
        SHOTS.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(SHOTS / f"{name}.png"), full_page=True)


def test_three_roles_through_the_real_ui(live, browser):
    app, base = live
    staff = make_user(app, "staff", name="Sam Support")
    admin = make_user(app, "admin", name="Alex Admin")
    errors = []

    # ---- student: register in the UI, sign in, submit a request
    s = _page(browser, errors)
    s.goto(f"{base}/")
    assert s.inner_text("h1.site-title") == "Student Support Case Management System"
    _shot(s, "00_home")
    s.goto(f"{base}/login")
    _shot(s, "01_login")
    s.click("text=Create an account")
    s.fill("#full_name", "Jamie Student")
    s.fill("#email", "jamie@example.test")
    s.fill("#student_id", "S4000001")
    s.fill("#course", "BSc Computing")
    s.fill("#password", PW)
    s.fill("#password_confirm", PW)
    _shot(s, "02_register")
    s.click("main form button[type=submit]")
    assert "/login" in s.url and "approve" in s.inner_text("body")

    # ---- the pending student cannot sign in yet; staff approve the registration in the UI
    _login(s, base, "jamie@example.test")
    assert "awaiting approval" in s.inner_text("main")
    t = _page(browser, errors)
    _login(t, base, staff["email"])
    assert "1" in t.inner_text("nav")  # pending-registrations badge next to "Students"
    t.goto(f"{base}/students/?approval=pending")
    assert "Jamie Student" in t.inner_text("main")
    _shot(t, "10_staff_pending_students")
    t.click("main table button:has-text('Approve')")
    assert "Registration approved" in t.inner_text("body")

    _login(s, base, "jamie@example.test")
    assert "Dashboard" in s.inner_text("nav")
    _shot(s, "03_student_dashboard")
    s.goto(f"{base}/cases/new")
    s.select_option("#category", "Wellbeing")
    s.fill("#title", "Struggling with stress")
    s.fill("#description", "I have been feeling overwhelmed and would like to speak to a counsellor soon.")
    _shot(s, "04_new_request")
    s.click("main form button[type=submit]")
    assert "Struggling with stress" in s.inner_text("main")
    case_url = s.url
    _shot(s, "05_student_case_view")

    # ---- staff: sees it in the queue, replies, adds a private note, approves, changes status
    t.goto(f"{base}/cases/")
    assert "Struggling with stress" in t.inner_text("main")
    _shot(t, "06_staff_queue")
    t.goto(case_url)
    t.fill("#body", "Hi Jamie, I have booked you a counselling slot on Monday.")
    t.click("text=Send reply")
    t.fill("#note", "PRIVATE: possible repeat contact, check history.")
    t.click("text=Save note")
    t.fill("#reason", "Counselling is appropriate; slot confirmed.")
    t.click("button:has-text('Approve')")
    assert "marked approved" in t.inner_text("body")
    t.select_option("#status", "Awaiting Student")
    t.click("form[action$='/manage'] button[type=submit]")
    _shot(t, "07_staff_case_view")

    # ---- staff manage the student record (edit name/course)
    t.goto(f"{base}/students/")
    t.click("text=Jamie Student")
    assert "Struggling with stress" in t.inner_text("main")
    _shot(t, "11_staff_student_record")
    t.click("text=Edit details")
    t.fill("#course", "BSc Computer Science")
    t.click("main form button[type=submit]")
    assert "Student details updated" in t.inner_text("body") and "BSc Computer Science" in t.inner_text("main")

    # ---- student sees the reply but never the staff-only note
    s.goto(case_url)
    body = s.inner_text("main")
    assert "counselling slot" in body and "Awaiting Student" in body
    assert "Decision: Approved" in body and "slot confirmed" in body
    assert "PRIVATE" not in body and "repeat contact" not in body

    # ---- admin: full control of staff accounts, requests and the audit trail
    a = _page(browser, errors)
    _login(a, base, admin["email"])
    a.goto(f"{base}/admin/users")
    assert "Sam Support" in a.inner_text("main")
    _shot(a, "08_admin_users")
    a.goto(case_url)
    assert "counselling slot" in a.inner_text("main") and "PRIVATE" in a.inner_text("main")  # admin reads everything
    a.goto(f"{base}/admin/users?role=staff")
    a.click("text=Manage")
    a.click("text=Edit details")
    a.fill("#full_name", "Sam Support-Lead")
    a.click("main form button[type=submit]")
    assert "Details updated" in a.inner_text("body") and "Sam Support-Lead" in a.inner_text("main")
    _shot(a, "12_admin_staff_account")
    a.goto(f"{base}/dashboard")
    _shot(a, "13_admin_dashboard")
    a.goto(f"{base}/admin/audit")
    assert "case.create" in a.inner_text("main")
    _shot(a, "09_admin_audit")
    a.goto(f"{base}/admin/audit/verify")
    assert "no tampering detected" in a.inner_text("main")

    # ---- a student cannot reach admin pages
    resp = s.goto(f"{base}/admin/users")
    assert resp.status == 403
    assert s.goto(f"{base}/students/").status == 403

    # ---- signing out ends the session
    s.goto(f"{base}/dashboard")
    s.click("text=/Sign out/")
    s.goto(f"{base}/cases/")
    assert "/login" in s.url

    # The one expected console message is the deliberate 403 above; anything else (e.g. a CSP violation) fails.
    unexpected = [e for e in errors if "status of 403" not in e]
    assert unexpected == [], f"Browser console/CSP errors: {unexpected}"
