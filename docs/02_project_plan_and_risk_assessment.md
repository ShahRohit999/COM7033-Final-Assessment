# 02 – Project Plan and Risk Assessment

**SSDLC stage:** Planning

## 1. Approach

Iterative secure development: each increment adds a feature **with** its security controls and tests, and is merged via a feature branch (see README "Branching strategy"). Security is a requirement from the first increment, not a final hardening phase.

## 2. Milestones and effort (module expectation: ~70 hours)

| # | Milestone | Deliverable | Est. hours | Exit criteria |
|---|---|---|---|---|
| M1 | Requirements & threat analysis | `01_…`, `04_…` | 8 | Reviewed against scenario; SR list agreed |
| M2 | Design | `03_design.md`, ER + DFD + trust boundaries | 8 | Trust boundaries justify each control |
| M3 | Core platform | App factory, config, 3 DBs, validators | 8 | App starts; schema created |
| M4 | Authentication & sessions | Register, login, lockout, timeouts, CSRF | 10 | Auth tests pass |
| M5 | Case workflow & RBAC | CRUD, replies, notes, policy layer | 12 | CRUD + access-control tests pass |
| M6 | Audit & admin | Hash-chained log, user admin, purge | 8 | Tamper tests pass |
| M7 | UI polish & accessibility | CSS, templates, CSP-clean pages | 6 | No inline script/style test passes |
| M8 | Testing & evaluation | Test plan/report, evaluation | 6 | All tests green; residual risks recorded |
| M9 | Packaging | README, deployment guide, repo, zip | 4 | Fresh clone installs and passes tests |

## 3. Resources and constraints

* Python 3.11+ (developed on 3.13), Flask 3, `cryptography`, SQLite (stdlib), pytest.
* Constraint: the build environment had **no package-install access**, so Flask-WTF, Flask-Login and Flask-Limiter were not available; equivalent controls (CSRF, session handling, rate limiting) were implemented directly and unit-tested. See evaluation report §5 for the trade-off.
* Single developer; no budget for external pen-testing.

## 4. Preliminary risk assessment

Likelihood (L) and impact (I) scored 1–5; **score = L × I**. Residual score is after the controls in this system.

### 4.1 Security risks

| ID | Risk | L | I | Score | Primary controls | Residual |
|---|---|---|---|---|---|---|
| R-1 | Unauthorised access to another student's case (IDOR) | 4 | 5 | 20 | SR-06, 404 responses, audit | Low (3) |
| R-2 | Credential guessing / stuffing | 4 | 4 | 16 | SR-01/02/03, generic errors | Medium (8) – no MFA |
| R-3 | Disclosure by database/file theft | 2 | 5 | 10 | SR-08/09, 0600 files | Medium (6) – category + identity data unencrypted; key on same host |
| R-4 | Insider misuse by staff (browsing sensitive cases) | 3 | 5 | 15 | Audit of every view and change; admin-only audit review (staff/admin may read all requests by design) | Medium (8) – detective, not preventive |
| R-5 | Stored XSS in case text | 3 | 4 | 12 | Autoescape, CSP | Low (2) |
| R-6 | CSRF changing case state | 3 | 3 | 9 | SR-12, SameSite=Lax | Low (2) |
| R-7 | Audit log tampering | 2 | 4 | 8 | Triggers + HMAC chain | Low (4) – attacker with key + file access could rebuild |
| R-8 | Denial of service / account lock-out abuse | 3 | 3 | 9 | Rate limits, size caps | Medium (6) |
| R-9 | Fake registration with someone else's Student ID | 3 | 4 | 12 | Email-domain option | Medium (8) – no email verification / SSO |
| R-10 | Secrets leaked or lost (key loss = data loss) | 2 | 5 | 10 | Env secrets, MultiFernet, production guard | Medium (5) – backup of keys is an operational duty |

### 4.2 Project risks

| ID | Risk | Mitigation |
|---|---|---|
| P-1 | Scope creep (notifications, attachments) | Out-of-scope list in evaluation report; core first |
| P-2 | Library not installable | Native implementations + tests (done) |
| P-3 | Late discovery of security flaws | Tests written alongside features; STRIDE before coding |
| P-4 | Time pressure near deadline | Pass-threshold items first, then higher bands |
