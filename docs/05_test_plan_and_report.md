# 05 – Test Plan and Report

**SSDLC stage:** Testing

## 1. Strategy

| Level | Purpose | Tooling | Location |
|---|---|---|---|
| Unit | Pure logic: validators, crypto, hashing, rate limiter | pytest | `test_validators.py`, `test_security_units.py` |
| Integration | HTTP-level behaviour of each feature against real (temporary) SQLite databases | pytest + Flask test client | `test_auth.py`, `test_cases.py`, `test_audit.py` |
| Security / STRIDE | Each threat in `04_threat_model_stride.md` has an attack-style test | pytest | `test_access_control.py`, `test_hardening.py`, `test_audit.py` |
| End-to-end (HTTP) | Complete user journeys across all three roles, plus CLI | pytest | `test_e2e.py` |
| End-to-end (browser) | Real Chromium drives the UI for student, staff and admin against a live server; fails on any CSP/console error | pytest + Playwright | `test_browser_e2e.py` |

Every test builds a fresh application with new empty databases and new random encryption keys (`tests/conftest.py`), so tests are independent and order-insensitive.

## 2. Results (run on 2 December 2026, Python 3.13, Flask 3.1.3)

```
159 passed, 4 skipped in ~35 s   (the 4 skips are the real-MongoDB contract tests; they run when TEST_MONGODB_URI is set)
```

| Module | Tests | Focus |
|---|---|---|
| `test_validators.py` | 7 | Field rules, password policy, allow-lists, control characters |
| `test_security_units.py` | 5 | Fernet round-trip/tamper/rotation, scrypt salting, sliding-window limiter |
| `test_auth.py` | 17 | Register, login, lockout, expiry, fixation, timeouts, CSRF, password change, forced change |
| `test_cases.py` | 17 | **CRUD**: create, read, update, withdraw, archive/restore, permanent delete; workflow; encryption at rest; pagination/filters |
| `test_access_control.py` | 23 | Anonymous, student, staff, admin boundaries; IDOR; mass assignment; role-change effect; user admin |
| `test_audit.py` | 13 | Event capture, attribution, no-content guarantee, triggers, chain tamper/delete/forge detection |
| `test_hardening.py` | 15 | Headers, CSP/inline check, XSS, SQLi, size limits, error leakage, rate limits, production guard-rails, file permissions, DB separation |
| `test_e2e.py` | 4 | Full 3-role journey; seed-demo CLI; production refusal; CLI tamper detection |
| `test_browser_e2e.py` | 1 | Real-browser 3-role journey, staff-note confidentiality, 403 on admin pages, sign-out, zero CSP violations; saves the screenshots in `docs/screenshots/` |
| `test_demo_mode.py` | 8 | Demo accounts: every role can sign in, seeding is idempotent, panel only in demo mode, off in production |
| `test_docstore.py` | 15 (+4 skipped) | Document-store contract run against the SQLite fallback and the in-memory MongoDB double (and a real server if `TEST_MONGODB_URI` is set); error translation, counters, concurrency-safe ids |
| `test_management.py` | 29 | Approval workflow, staff/admin student management, staff edit and approve/reject of requests, admin staff management, DB upgrade and legacy migration, home-page title |
| `test_nosql_safety.py` | 6 | Operator-injection in query strings, form fields and URLs on both backends |
| **Total** | **159 passed + 4 skipped** | |

Run them: `pip install -r requirements-dev.txt && playwright install chromium && python -m pytest -v`

## 3. Requirement coverage

| Requirement area | Covered by |
|---|---|
| BR-S1 – BR-S6 (student) | `test_auth`, `test_cases`, `test_e2e` |
| BR-T1 – BR-T6 (staff) | `test_cases`, `test_e2e` |
| BR-A1 – BR-A6 (admin) | `test_access_control`, `test_cases` (purge), `test_audit` |
| SR-01 – SR-21 | See the "Test" column in `04_threat_model_stride.md` and the traceability table in `01_requirements_specification.md` §7 |

## 4. Selected manual / live checks performed

| Check | Result |
|---|---|
| Started the real server (`python run.py`), `GET /` | 200 |
| Response headers on `/login` | CSP, X-Frame-Options, X-Content-Type-Options, Cache-Control: no-store present; session cookie HttpOnly + SameSite=Lax |
| `POST /login` via curl without CSRF token | 400 |
| `flask --app run seed-demo`, then `verify-audit` | Demo data loaded; chain OK |
| Database files after start-up | Mode `0600`, no keys in repository tree |

## 5. Not done (honest limitations of the testing)

* **No real MongoDB server was available**, and `pymongo` could not be installed. The MongoDB adapter is exercised through an in-memory double (`tests/fake_pymongo.py`) that mimics the calls used. Behaviour against a real server (indexes, timeouts, auth) is untested; use `TEST_MONGODB_URI` to run the contract tests there. Dockerfile and docker-compose.yml were not built.

* **Browser testing covers one journey in one browser (Chromium)**. No cross-browser, mobile-viewport or formal accessibility audit (e.g. axe, screen reader). The templates use semantic HTML, labels and focus styles, but this has not been measured.
* **No automated coverage figure** (the `coverage` package was not installed). Coverage was reasoned about from the requirement mapping above instead.
* **No dynamic scanner or penetration test** (OWASP ZAP, Burp). The STRIDE tests are hand-written attack cases, not a substitute.
* **No load/performance testing.** Scrypt cost and per-row decryption are expected to be acceptable at department scale but are unmeasured.
* **Dependency scanning** (`pip-audit`) was not run because the build environment had no network access; do this before deployment.
* The **Dockerfile** and the nginx/gunicorn configuration in the deployment guide were written but not executed in the build environment.

## 6. Defects found and fixed during testing

| Defect | Found by | Fix |
|---|---|---|
| CLI commands raised "Working outside of application context" | `test_e2e` CLI tests | Added `@with_appcontext` to each command |
| Inline `style=` attribute in a template would have been blocked by the CSP | Design review while writing the CSP-cleanliness test | Replaced with a CSS class; `test_no_inline_scripts_or_styles_in_pages` now guards it |
| Two tests assumed audit entries that the code (correctly) does not write for list pages | Test failures | Corrected the tests, not the code |
