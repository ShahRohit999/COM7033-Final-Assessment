# Student Support Case Management System

Secure Flask web application for a university Student Support Service.
**Module:** COM7033 Secure Software Development · **Assessment 1:** Software Artefact

Students submit and track support requests (academic, financial, wellbeing, disability, accommodation, other).
Support staff triage and resolve them. Administrators manage users and oversee the system. Every action is
audited. This replaces the email-and-spreadsheet process described in the scenario, which had weak security,
poor auditing and inconsistent case handling.

![Staff case view](docs/screenshots/07_staff_case_view.png)

## Features by role

| Role | Can do | Cannot do |
|---|---|---|
| **Student** | Self-register (account waits for staff/admin approval), sign in once approved, submit a request, edit it while it is `New`, reply, withdraw, track status, see the Approved/Rejected decision and reason | See anyone else's case, see internal staff notes, reach staff/admin pages |
| **Staff** | **Students area:** search, approve/reject registrations, create, edit (name, ID, email, course), disable, reset password. **Requests:** see all, filter (incl. decision), read, **edit any request's details**, **approve/reject with a reason**, reply, private notes, set status/priority, assign, archive | Manage staff/admin accounts, view the audit log, delete cases |
| **Administrator** | Everything staff can do, **plus** full control of **all staff and admin information** (create, edit name/email/role, disable, reset password, workload), view the audit log and verify its integrity, permanently erase archived cases (typed confirmation + password) | Disable/demote themselves; staff and admin reads/changes are audited, not hidden |

Case workflow: `New → In Progress → Awaiting Student → Closed` (a student reply on an `Awaiting Student` case moves it back to `In Progress`).

## Quick start

Requires Python 3.11+ (developed on 3.13).

```bash
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
python run.py                                            # http://127.0.0.1:5000
```

On the first run in development, `python run.py` **automatically creates the demo accounts for all three roles**
(only if no administrator exists yet) and prints them in the terminal; they are also listed on the sign-in page.
You can also load them manually with `flask --app run seed-demo`. Demo mode is switched off with `SSC_DEMO=0` and is
always off when `APP_ENV=production`.

Demo accounts created by `seed-demo` (**public, demo-only passwords**; the command refuses to run when `APP_ENV=production`):

| Role | Email | Password |
|---|---|---|
| Admin | admin@example.test | `Demo-Admin-Pass-1!` |
| Staff | staff@example.test | `Demo-Staff-Pass-1!` |
| Staff | staff2@example.test | `Demo-Staff-Pass-2!` |
| Student | student@example.test | `Demo-Student-Pass-1!` |
| Student | student2@example.test | `Demo-Student-Pass-2!` |

## Databases: MongoDB + SQLite

* **MongoDB** stores the support requests (one document per request, with replies and staff notes embedded; free text is encrypted before it is written).
* **SQLite** stores user identities/approval state (`users.db`) and the tamper-evident audit log (`audit.db`).

```bash
docker run -d --name ssc-mongo -p 27017:27017 mongo:7
pip install pymongo                                      # already in requirements.txt
export MONGODB_URI=mongodb://localhost:27017             # Windows PowerShell: $env:MONGODB_URI="mongodb://localhost:27017"
python run.py                                            # banner shows: Case storage: mongodb ...
```
Or run both services with `docker compose up --build` (see `docker-compose.yml`, `.env.example`).
Without `MONGODB_URI`, development falls back to an embedded SQLite document store (a warning is logged) so the app still runs; **production refuses to start without MongoDB**.

> **Honest limitation:** the MongoDB code was tested against an in-memory test double and the SQLite fallback, not a real `mongod` (none was available while building). Run `TEST_MONGODB_URI=mongodb://localhost:27017 python -m pytest tests/test_docstore.py` against a real server to run the same contract tests there.

Student sign-ups are `pending` until staff/admin approve them (`STUDENT_APPROVAL_REQUIRED=0` disables this). Demo-only pending student: `casey@example.test` / `Demo-Student-Pass-3!` appears in the Students area to try approval.

Create a real administrator with `flask --app run create-admin` (the password is prompted, never passed as an argument).
Verify the audit trail from the command line with `flask --app run verify-audit`.

## Run the tests

```bash
playwright install chromium          # one-off, only for the browser test (it skips itself if unavailable)
python -m pytest                     # ~163 tests: unit, integration, security (STRIDE), NoSQL safety, end-to-end, browser
SSC_SCREENSHOTS=1 python -m pytest tests/test_browser_e2e.py   # regenerate docs/screenshots/
```

## Security considerations (what is implemented and why)

| Threat (STRIDE) | Control | Where |
|---|---|---|
| **S**poofing | scrypt salted password hashing; 12-character minimum with common-password/name checks; account lockout after 5 failures (15 min); identical error for every login failure plus dummy hash to equalise timing; new session on login (anti-fixation); idle (20 min) and absolute (8 h) timeouts; sessions revoked server-side on password change/deactivation | `security.py`, `auth.py` |
| **T**ampering | CSRF synchroniser token on every state-changing request; parameterised SQL only; allow-list validation of every field; DB `CHECK` constraints; server-side workflow rules; audit log is append-only (SQLite triggers) | `security.py`, `validators.py`, `db.py` |
| **R**epudiation | Hash-chained, HMAC-signed audit trail of every sign-in, view, change and denial; admin integrity verification | `audit.py` |
| **I**nformation disclosure | Case title, description, messages and internal notes encrypted at rest (Fernet, key rotation supported); **separate stores** (SQLite identities, MongoDB cases, SQLite audit); object-level authorisation returning 404 (no ID enumeration); staff/admin access to content is attributed in the audit log; strict CSP, `no-store` caching, HttpOnly + SameSite cookies, generic error pages; secrets only from environment in production | `security.py`, `policy.py`, `db.py` |
| **D**enial of service | Per-IP / per-user sliding-window rate limits; request size cap (64 KB); pagination | `security.py`, `cases.py` |
| **E**levation of privilege | Central RBAC decorator + object-level policy functions; roles re-read from the database on every request; self-registration can only create students; mass-assignment tested | `security.py`, `policy.py` |

Full analysis: [`docs/04_threat_model_stride.md`](docs/04_threat_model_stride.md). Trust boundaries are in
[`docs/03_design_document.md`](docs/03_design_document.md).

**Known limitations** (see [`docs/07_evaluation_report.md`](docs/07_evaluation_report.md)): no multi-factor
authentication; no email verification at registration; in-memory rate limiter (single process); no search over
encrypted text (a deliberate trade-off); encryption keys live in the environment rather than a managed KMS;
no pen-test or dependency scan was run in the build environment.

## Project structure

```
app/
  __init__.py     application factory, secrets handling, error pages
  security.py     encryption, hashing, CSRF, rate limiting, sessions, RBAC, headers
  policy.py       object-level authorisation rules (who may do what to which case)
  db.py           SQLite schemas (users, audit) + connection handling
  docstore.py     MongoDB store (and embedded SQLite fallback) for support requests
  users_repo.py   cases_repo.py   audit.py    data access and audit trail
  people.py       staff/admin management of student accounts and approvals
  credentials.py  one-time temporary password page
  auth.py  cases.py  admin.py  main.py         routes (blueprints)
  validators.py   input validation (allow-lists, length, control characters)
  cli.py          init-db, create-admin, seed-demo, verify-audit
  templates/ static/                           UI (no inline JS/CSS, so CSP can be strict)
tests/            unit, integration, security, e2e, browser e2e
docs/             SSDLC documents 01-07 and screenshots
scripts/          create_git_history.sh, push_to_github.sh, make_zip.sh
```

## SSDLC documentation

| Stage | Document |
|---|---|
| Requirements | [01 Requirements specification](docs/01_requirements_specification.md) |
| Planning | [02 Project plan and risk assessment](docs/02_project_plan_and_risk_assessment.md) |
| Design | [03 Design document](docs/03_design_document.md) · [04 STRIDE threat model](docs/04_threat_model_stride.md) |
| Testing | [05 Test plan and report](docs/05_test_plan_and_report.md) |
| Deployment | [06 Deployment guide](docs/06_deployment_guide.md) |
| Evaluation | [07 Evaluation report](docs/07_evaluation_report.md) |

## Deployment

Production needs `APP_ENV=production` plus `SECRET_KEY`, `AUDIT_HMAC_KEY` and `FIELD_ENCRYPTION_KEYS`
(the app refuses to start without them). Run behind a TLS proxy. See [`.env.example`](.env.example),
the [deployment guide](docs/06_deployment_guide.md) and the [`Dockerfile`](Dockerfile)
(the Dockerfile has not been built in the authoring environment; test it in staging).

## Generative AI use

See [`AI_USE_STATEMENT.md`](AI_USE_STATEMENT.md).

Improved Project Documentation
