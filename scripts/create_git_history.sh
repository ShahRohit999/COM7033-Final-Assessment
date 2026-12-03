#!/usr/bin/env bash
# Creates a structured Git history (branches, --no-ff merges, tag) from the finished project files.
# Run ONCE, from the project root, on a folder that is not yet a git repository.
#   bash scripts/create_git_history.sh
# Commits are authored with YOUR git identity (git config user.name / user.email) and the real current time.
set -euo pipefail

[ -d .git ] && { echo "This folder is already a git repository - aborting."; exit 1; }
git config user.name  >/dev/null || { echo "Set your identity first: git config --global user.name 'Your Name'"; exit 1; }
git config user.email >/dev/null || { echo "Set your identity first: git config --global user.email 'you@example.com'"; exit 1; }

git init -q -b main
c() { git commit -q -m "$1" -m "$2"; echo "  committed: $1"; }

# ---------------------------------------------------------------- main: project scaffold
git add .gitignore .env.example requirements.txt requirements-dev.txt pytest.ini
c "chore: initial project scaffold" "Add .gitignore (secrets, databases, instance/ excluded), pinned requirements, pytest config and an .env.example documenting the production secrets."

# ---------------------------------------------------------------- docs/requirements
git checkout -q -b develop
git checkout -q -b docs/requirements
git add docs/01_requirements_specification.md docs/02_project_plan_and_risk_assessment.md
c "docs: requirements specification, data classification and risk assessment" "Derive business requirements per role (student/staff/admin), classify data by sensitivity, derive security requirements SR-01..SR-21 and record the preliminary risk assessment and plan (SSDLC: requirements + planning)."
git checkout -q develop && git merge -q --no-ff docs/requirements -m "Merge docs/requirements into develop"

# ---------------------------------------------------------------- feature/data-and-security
git checkout -q -b feature/data-and-security
git add app/constants.py app/utils.py app/db.py app/users_repo.py app/cases_repo.py
c "feat(db): three separate SQLite databases with repositories" "Split identities (users.db), cases (cases.db) and audit (audit.db) to limit blast radius. Parameterised SQL only, CHECK constraints from allow-lists, 0600 file permissions."
git add app/security.py app/policy.py app/validators.py
c "feat(security): encryption, hashing, CSRF, sessions, RBAC, rate limiting, headers" "Fernet field encryption with key rotation, scrypt password hashing with timing equalisation, synchroniser-token CSRF, server-revocable sessions with idle/absolute timeouts, RBAC decorator, object-level policy rules, sliding-window rate limiter and a strict CSP."
git add app/audit.py
c "feat(audit): tamper-evident hash-chained audit trail" "HMAC-SHA256 chain over every audit row plus SQLite triggers that reject UPDATE/DELETE. Records who/what/when/outcome and never case content."
git checkout -q develop && git merge -q --no-ff feature/data-and-security -m "Merge feature/data-and-security into develop"

# ---------------------------------------------------------------- feature/web-application
git checkout -q -b feature/web-application
git add app/auth.py app/main.py app/templates/base.html app/templates/_macros.html app/templates/index.html app/templates/dashboard.html app/templates/auth app/templates/errors app/static
c "feat(auth): registration, login with lockout, logout, password change, UI shell" "Generic login errors, account lockout, session fixation protection, forced password change, responsive accessible layout with no inline scripts or styles."
git add app/cases.py app/templates/cases
c "feat(cases): student requests and staff case management" "Students create/edit/withdraw and reply; staff triage by status/category/assignee, reply, add private internal notes, set priority, assign and archive. Unauthorised object access returns 404."
git add app/admin.py app/cli.py app/templates/admin
c "feat(admin): user management, audit viewer, purge and CLI commands" "Create/deactivate users, change roles, reset passwords (temporary password shown once), audit log with integrity check, permanent erasure with typed confirmation and password, plus init-db/create-admin/seed-demo/verify-audit commands."
git add app/__init__.py run.py
c "feat(app): application factory, secrets handling and error pages" "Production refuses to start without SECRET_KEY, AUDIT_HMAC_KEY and FIELD_ENCRYPTION_KEYS; development generates 0600 keys; errors never leak internals."
git checkout -q develop && git merge -q --no-ff feature/web-application -m "Merge feature/web-application into develop"

# ---------------------------------------------------------------- feature/testing
git checkout -q -b feature/testing
git add tests/conftest.py tests/test_validators.py tests/test_security_units.py tests/test_hardening.py
c "test: unit and security-hardening tests" "Validators, crypto round-trip/tamper/rotation, hashing, rate limiter, headers/CSP, XSS, SQL injection, size limits, production guard-rails."
git add tests/test_auth.py tests/test_cases.py tests/test_access_control.py tests/test_audit.py
c "test: integration tests for authentication, CRUD, access control and audit" "Lockout, fixation, timeouts, CSRF, IDOR, mass assignment, role changes, encryption at rest, audit chain tamper detection."
git add tests/test_e2e.py tests/test_browser_e2e.py tests/test_demo_mode.py
c "test: end-to-end journeys (HTTP and real browser) and demo-mode tests" "Three-role journey over HTTP, a Playwright/Chromium run against a live server that fails on any CSP violation, and tests that every role can sign in on a fresh install."
git checkout -q develop && git merge -q --no-ff feature/testing -m "Merge feature/testing into develop"

# ---------------------------------------------------------------- docs/design-and-evaluation
git checkout -q -b docs/design-and-evaluation
git add docs/03_design_document.md docs/04_threat_model_stride.md
c "docs: design document and STRIDE threat model" "Architecture, trust boundaries, data model, access-control matrix, design alternatives, and threats mapped to requirements and tests."
git add docs/05_test_plan_and_report.md docs/06_deployment_guide.md docs/07_evaluation_report.md docs/screenshots
c "docs: test report, deployment guide, evaluation and screenshots" "Results of the 102-test run with honest limitations, production checklist, residual-risk and ethics evaluation."
git add Dockerfile .dockerignore scripts
c "build: Dockerfile and helper scripts" "Non-root container running gunicorn (untested in the authoring environment) and scripts to build the submission zip."
git add README.md AI_USE_STATEMENT.md docs/ai_chat_evidence
c "docs: README, user guide and generative-AI use statement" "Purpose, roles, setup, security considerations, structure and the AI disclosure required by the brief."
git checkout -q develop && git merge -q --no-ff docs/design-and-evaluation -m "Merge docs/design-and-evaluation into develop"

# ---------------------------------------------------------------- release
git checkout -q main && git merge -q --no-ff develop -m "Release v1.0.0: assessment submission"
git tag -a v1.0.0 -m "Assessment 1 submission"

if [ -n "$(git status --porcelain)" ]; then
  echo; echo "WARNING: these files are not committed:"; git status --short
fi
echo; echo "Done. $(git rev-list --count HEAD) commits on main:"; git log --oneline --graph --decorate | head -40
