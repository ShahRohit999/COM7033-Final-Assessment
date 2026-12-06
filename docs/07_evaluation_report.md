# 07 – Evaluation Report

**SSDLC stage:** Evaluation and Maintenance

## 1. How well do the controls mitigate the identified risks?

| Risk (see `02_…`) | Initial | Residual | Evidence | Assessment |
|---|---|---|---|---|
| R-1 IDOR / cross-student access | 20 | 3 | 5 IDOR tests; central `policy.py`; 404 on foreign ids | **Strong.** One policy module and tests on every verb (GET/reply/edit/withdraw). |
| R-2 Credential attacks | 16 | 8 | Lockout, rate limit, scrypt, generic errors, policy | **Good, not complete.** No MFA; online guessing is throttled but a stolen/phished password still works. |
| R-3 Data-at-rest theft | 10 | 6 | Tests show plaintext absent from DB bytes; DB separation | **Good for free text.** Names, emails, category and timestamps are plaintext; the key lives in the same host's environment, so a full host compromise defeats it. |
| R-4 Insider misuse | 15 | 8 | Every view and change audited; only admins read the audit | **Detective, not preventive.** Any staff member *or admin* can open and edit any request (required so the team can manage requests); need-to-know is by role, not assignment. Accepted residual risk. |
| R-5/R-6 XSS / CSRF | 12 / 9 | 2 / 2 | Escaping tests, CSP check, CSRF test on every POST | **Strong.** No JS, no inline code, token on all state changes. |
| R-7 Audit tampering | 8 | 4 | Trigger and hash-chain tests, CLI verification | **Good.** Tamper-*evident*, not tamper-*proof* (see §3). |
| R-8 DoS | 9 | 6 | Per-IP/per-user limits, 64 KB cap | **Basic.** Adequate for abuse, not for distributed attacks. |
| R-9 Identity spoofing at registration | 12 | 8 | Optional domain restriction | **Weakest area.** Anyone with a valid-looking domain email can register as any Student ID. |
| R-10 Key loss/leak | 10 | 5 | Env secrets, production guard, rotation support | **Operational.** Needs documented key custody. |

## 2. Trade-offs: usability vs performance vs security

| Decision | Security gain | Cost | Why this balance |
|---|---|---|---|
| 20-minute idle / 8-hour absolute session | Limits hijack window on shared lab PCs | Staff may be signed out mid-reply (draft lost) | Case data is highly sensitive; mitigated by short forms |
| Lockout after 5 failures for 15 minutes | Stops online guessing | An attacker can deliberately lock a victim out (D-4) | Temporary lock + per-IP limit; alternative is CAPTCHA/MFA |
| Generic login/registration errors | Prevents account enumeration | Users cannot tell *why* sign-in failed | Standard practice for sensitive systems |
| 12-character minimum, no composition rules | Strong guidance (NIST 800-63B style), fewer forgotten passwords | None significant | Length beats complexity rules; common/contextual passwords blocked |
| Field-level encryption | Confidentiality of free text | Cannot search/sort on encrypted columns; decrypt per row on list pages (≤15 rows) | Search is by structured fields (status, category, assignee) only |
| Category stored in plaintext | Enables filtering and queue views | Reveals sensitive *type* of request to anyone with DB access | Accepted; alternative is encrypting and filtering in memory |
| Staff and admin can read/edit all requests and manage all accounts | Support team can resolve any request or account problem | Larger insider-risk surface (earlier design hid content from admins) | Required by the service; mitigated by audit of every access and change |
| 404 instead of 403 for foreign cases | No enumeration | Slightly less informative debugging | Worth it; denial still audited |
| Fail-closed audit logging | No action without evidence | An audit-DB outage stops the service | Accountability is a core business objective (BO3) |
| No JavaScript | Tiny attack surface, strict CSP | Page reloads for every action; no live updates | Acceptable for a case-management workflow |
| scrypt on every login | Strong against offline cracking | ~50–100 ms CPU per attempt (also a DoS amplifier, hence the rate limit) | Industry-normal cost |

## 3. Known limitations and residual risks

1. **No MFA / SSO.** Production should federate with the university identity provider (OIDC/SAML), which also solves registration spoofing (R-9) and joiner/leaver management.
2. **Audit chain keyed with an application secret.** An attacker who obtains both the database *and* `AUDIT_HMAC_KEY` can rebuild a valid chain. Mitigation: keep the key in a secret manager separate from the DB, and periodically export the latest `entry_hash` to an external write-once location.
3. **Single-process rate limiter** (in-memory). Multiplies by worker count; resets on restart. Redis-backed limiter or proxy limits recommended.
4. **Broad staff visibility.** All staff can read all cases. A stronger model would restrict Wellbeing/Disability cases to specialist teams or to assignees, with break-glass access (audited).
5. **No key re-encryption tool** (rotation is supported for reading; the batch rewrite script is not included).
6. **No notifications.** Students must sign in to see replies. Email notifications would need a design that avoids putting case content in email.
7. **No attachments.** Deliberately omitted: file upload adds malware, storage and parsing risk; evidence is handled out-of-band for now.
8. **MongoDB path validated only against a test double** (no real server was available). Run the contract tests with `TEST_MONGODB_URI` before relying on it. SQLite write concurrency for identities/audit is fine for department scale; see scalability path in `03_…` §7.
9. **Flask's default session cookie is signed, not encrypted.** It contains only the user id, token version, timestamps and CSRF token – no case data – but a server-side session store would be stricter.
10. **Retention is manual.** Archiving and purging are explicit admin/staff actions; automated retention schedules are not implemented.
11. **Verification gaps:** see `05_…` §5 (no pen-test, no accessibility audit, no load test, no dependency scan).

## 4. Alternative approaches considered

* **Hybrid SQLite + MongoDB** (adopted) – MongoDB holds requests as documents, SQLite holds identities and the audit chain. Cost: an extra service to secure and a second backup path. Single-store alternatives were simpler but lost either the document model or the audit triggers.
* **JWT / stateless sessions** – rejected because revocation (disable user, role change) must be immediate.
* **Whole-database encryption (SQLCipher)** – attractive, but needs native builds; field-level encryption was sufficient for the Restricted class and also protects exports.
* **Role "case worker per category"** – would reduce insider risk (limitation 4) at the cost of workflow complexity; recommended next step.

## 5. Use of libraries versus custom code

Third-party security components used: `cryptography` (Fernet authenticated encryption, MultiFernet rotation), Werkzeug (scrypt password hashing, signed sessions), Jinja2 (auto-escaping). The CSRF protection, rate limiter and session lifecycle are **custom, small and unit-tested** because Flask-WTF, Flask-Login and Flask-Limiter could not be installed in the build environment. For production, replacing them with the maintained extensions is advisable: they have wider review and edge-case coverage. The repository layer keeps this swap local.

## 6. Ethical reflection

* **Special-category data.** Disability and wellbeing disclosures are among the most sensitive data a university holds. The design treats free text as Restricted, minimises what is logged, and keeps it out of logs; staff and administrators can read it because they run the service, and every access is audited.
* **Power and trust.** Students disclose because they trust the service. The system therefore makes staff access *visible* (audit) and tells students that access is logged, rather than relying on staff goodwill alone.
* **Transparency vs surveillance.** Auditing is itself personal data processing about staff and students; it records identifiers and outcomes, not content, and is limited to administrators. A privacy notice should explain this.
* **Rights.** Students can see their full record; archive and purge support retention limits and erasure requests. A real deployment needs a documented process for subject access requests and for legal holds.
* **Safeguarding.** A support system can receive disclosures of risk to life. Every page carries emergency and Samaritans contact details, but the service needs a human out-of-hours escalation policy – software cannot replace it.
* **Equality and accessibility.** Disability support users must be able to use the service. The UI uses semantic markup, labelled fields, visible focus and works without JavaScript; formal accessibility testing (WCAG 2.2 AA) is still required.
* **Legal frame (to be confirmed with the university's Data Protection Officer):** UK GDPR and the Data Protection Act 2018 (lawful basis, special-category conditions, Article 32 security, data-subject rights, DPIA before go-live), the Equality Act 2010, and the Computer Misuse Act 1990, which is part of why unauthorised access is logged.
* **Responsible AI use.** Most of the code, tests and documentation were generated with Claude under my direction; see `../AI_USE_STATEMENT.md`.

## 7. Recommended next steps (priority order)

1. SSO/MFA and identity-proofed registration.
2. Replace custom CSRF/session/rate-limit code with maintained extensions + Redis.
3. Case-worker scoping and audited break-glass for sensitive categories.
4. Dependency scanning and automated tests in CI (GitHub Actions), plus ZAP baseline scan.
5. Key re-encryption tool, backup/restore drills, external anchoring of the audit chain.
6. Email notifications without content; accessibility audit; load test.
