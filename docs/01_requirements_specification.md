# 01 – Requirements Specification

**SSDLC stage:** Requirements Analysis · **Module:** COM7033 Secure Software Development

## 1. Scenario and objectives

The university Student Support Service currently handles wellbeing, academic, financial, disability and accommodation requests through email and spreadsheets. The scenario identifies three problems: **security concerns**, **poor auditing**, and **inconsistent case management**.

| # | Business objective | Success measure |
|---|---|---|
| BO1 | One consistent workflow for every request | Every case has a reference, category, status and owner |
| BO2 | Protect highly sensitive personal data | Case text encrypted at rest; access limited by role and ownership |
| BO3 | Accountability for every access and change | Tamper-evident audit trail attributable to a person |
| BO4 | Students can self-serve and track progress | Student can submit, track and converse without email |

## 2. Stakeholders

| Stakeholder | Interest | Concern |
|---|---|---|
| Students | Get help quickly and privately | Who can read my disclosure? |
| Support staff | Triage, respond, record notes | Efficient workload view; private notes |
| Administrators | Run the system, oversee, retain/delete data | Least privilege; evidence for investigations |
| Data Protection Officer | Lawful, minimal, accountable processing | Special-category data, retention, subject rights |
| University IT/Security | Operable, patchable, monitorable | Secrets, deployment, logging |
| Attackers (threat actors) | Curiosity, fraud, disruption | See threat model |

## 3. Business requirements (by role)

### 3.1 Student
| ID | Requirement |
|---|---|
| BR-S1 | Register with Student ID, name, course, email; sign in/out |
| BR-S2 | Submit a request in a category (Academic, Financial, Wellbeing, Disability, Accommodation, Other) |
| BR-S3 | See only **my** requests, with status and last update |
| BR-S4 | Exchange messages with staff on a request |
| BR-S5 | Correct a request while it is still **New** (before triage) |
| BR-S6 | Withdraw a request |

### 3.2 Support staff
| ID | Requirement |
|---|---|
| BR-T1 | View and filter the case queue by status, category, assignment (urgent first) |
| BR-T2 | Assign cases to themselves/colleagues (auto-assign on first reply) |
| BR-T3 | Update status (New / In Progress / Awaiting Student / Closed) and priority |
| BR-T4 | Reply to the student |
| BR-T5 | Record **internal notes** invisible to students |
| BR-T6 | Archive closed cases; restore if needed |

### 3.3 Administrator
| ID | Requirement |
|---|---|
| BR-A1 | Create staff/admin/student accounts; assign roles |
| BR-A2 | Disable/enable accounts; reset passwords |
| BR-A3 | Assign cases and oversee volumes **without reading case content** |
| BR-A4 | Review and verify the audit log |
| BR-A5 | Permanently delete archived cases (retention/erasure) |
| BR-A6 | Dashboard of system health (counts, audit integrity) |

### 3.4 Cross-cutting
| ID | Requirement |
|---|---|
| BR-X1 | Every authentication event, case access, change and denied attempt is audited with actor, time, IP and outcome |
| BR-X2 | The service remains available to legitimate users under abusive traffic |
| BR-X3 | Operable by university IT: documented setup, backup and key management |

## 4. Data classification

The scenario says the attributes must be used "to reason about business value, access control needs, and data sensitivity".

| Attribute | Class | Why | Controls |
|---|---|---|---|
| Support request **description**, **title**, **messages**, **internal notes** | **Restricted** | Free text routinely contains health, disability, financial and family information – *special category data* under UK GDPR Art. 9 | Field-level encryption (Fernet); role + ownership checks; never written to logs/audit; readable by staff/admin only, every access audited |
| Student name, Student ID, email, course | Confidential | Directly identifying personal data | Separate users DB; access by role; shown to staff/admin only |
| Support category | Confidential | "Disability"/"Wellbeing" *reveals* sensitive facts even without text | Not encrypted (needed for filtering) → access control + audit; residual risk R-3 |
| Case status, priority, assigned staff, dates | Internal | Operational metadata | Access control |
| Password hash, failed attempts, lock time | Restricted (secret) | Credential compromise | scrypt, salted; owner-only DB file; never displayed |
| Audit entries | Confidential / integrity-critical | Evidence; contain IPs and ids | Append-only, HMAC hash chain, admin-only view; no case content |

## 5. Security requirements derived from the business requirements

*CIA = Confidentiality / Integrity / Availability.*

| ID | Security requirement | CIA | Derived from | Implemented in |
|---|---|---|---|---|
| SR-01 | Authenticate every user; passwords stored only as salted memory-hard hashes | C | BR-S1, all | `security.hash_password` (scrypt) |
| SR-02 | Enforce password policy (≥12 chars, block common/contextual passwords) | C | BR-S1 | `validators.validate_password_strength` |
| SR-03 | Throttle and lock out repeated login failures; do not reveal which accounts exist | C, A | BR-S1, BR-X2 | `auth.login`, `users_repo.register_failed_login`, `RateLimiter` |
| SR-04 | Secure session handling: HttpOnly/SameSite/Secure cookies, regeneration on login, idle + absolute timeout, server-side revocation | C | BR-S1, BR-A2 | `security.load_user`, `auth.login` |
| SR-05 | Role-based access control on every route | C, I | BR-T*, BR-A* | `security.roles_required` |
| SR-06 | Object-level authorisation: students only reach their own cases; 404 for others | C | BR-S3 | `policy.can_view_case`, `cases._load_case` |
| SR-07 | Staff and admins can read and manage all student requests and student accounts; every such access is audited (accountable, not prevented). Student registrations need staff/admin approval before first sign-in | C, I | BR-A3 | `policy.can_read_content`, `people.py`, `auth.login` |
| SR-08 | Encrypt Restricted free text at rest with authenticated encryption; keys outside the database; support rotation | C, I | BR-X3, data classification | `security.encrypt_field`, `MultiFernet` |
| SR-09 | Keep identity (SQLite), case (MongoDB) and audit (SQLite) data in separate stores | C, I | data classification | `db.py`, `docstore.py` |
| SR-10 | Validate all input server-side with allow-lists and length limits; parameterised SQL only | I | all forms | `validators.py`, `*_repo.py` |
| SR-11 | Escape all output; strict CSP with no inline script/style | C, I | all pages | Jinja autoescape, `set_security_headers` |
| SR-12 | CSRF protection on every state-changing request | I | all POSTs | `security.enforce_csrf` |
| SR-13 | Ignore client-supplied privileged fields (role, status, assignee, priority) | I | BR-S2, BR-S5 | explicit field whitelists in views |
| SR-14 | Enforce workflow integrity: student edits only while New; archive only when Closed; no changes to archived cases | I | BR-S5, BR-T6 | `policy.py`, `cases.py` |
| SR-15 | Tamper-evident, append-only audit log; never contains case content; fail closed | I | BR-X1 | `audit.py`, DB triggers |
| SR-16 | Generic error pages; no stack traces or internals shown | C | all | `create_app` error handlers |
| SR-17 | `Cache-Control: no-store`, HSTS (production), restrictive security headers | C | BR-S3 | `set_security_headers` |
| SR-18 | Prevent admin lock-out and privilege confusion (no self-demotion; role/active changes revoke sessions) | I, A | BR-A1/A2 | `admin.py`, `token_version` |
| SR-19 | Step-up authentication for irreversible deletion (typed confirmation + password) | I | BR-A5 | `admin.purge_case` |
| SR-20 | Cap request size; rate-limit writes | A | BR-X2 | `MAX_CONTENT_LENGTH`, `rate_limit` |
| SR-21 | Production refuses to start without secrets; demo data refused in production | C | BR-X3 | `create_app`, `cli.seed_demo_command` |

## 6. Ethical, legal and professional requirements

| ID | Requirement | Where addressed |
|---|---|---|
| ER-1 | **Data minimisation** – collect only what is needed; audit log holds ids/outcomes, not content | Schema, `audit.py` |
| ER-2 | **Need-to-know / accountability** – staff and admins can read requests because they run the service; every view and change is logged so inappropriate browsing is detectable (a detective rather than preventive control) | `policy.py`, `case.view` audit |
| ER-3 | **Transparency** – footer states all access is logged; students see who replied and when | `base.html`, `view.html` |
| ER-4 | **Accountability** – named actors in audit, hash-chain verification | `audit.py` |
| ER-5 | **Storage limitation / erasure** – archive then permanent purge | `admin.purge_case` |
| ER-6 | **Safeguarding signposting** – emergency/Samaritans contact shown on every page | `base.html` |
| ER-7 | **Accessible UI** – semantic HTML, labels, skip link, focus states, responsive layout | templates, CSS |
| ER-8 | Legal frame (to be confirmed by the university DPO): UK GDPR and Data Protection Act 2018 (special category data, Art. 5 principles, Art. 32 security, data-subject rights); Equality Act 2010 (disability information); Computer Misuse Act 1990 (access offences, motivates access logging) | `07_evaluation_report.md` |

## 7. Traceability: scenario → business need → threat → mitigation → test

| Scenario problem | Business need | Threat (STRIDE ref) | Mitigation | Verified by |
|---|---|---|---|---|
| "email and spreadsheets … security concerns" | BO2, BR-S3 | I-1 other students read my case | SR-06 object-level checks | `test_access_control::test_student_cannot_access_another_students_case` |
| same | BO2 | I-3 database file stolen | SR-08, SR-09 | `test_cases::test_case_text_is_encrypted_at_rest`, `test_hardening::test_separate_databases…` |
| same | BR-S1 | S-1 password guessing | SR-01/02/03 | `test_auth::test_account_lockout…`, `test_hardening::test_rate_limit_on_login…` |
| same | BR-S1 | S-2 session hijack/fixation | SR-04 | `test_auth::test_session_is_regenerated_on_login`, timeouts |
| same | BR-T5 | I-2 notes leak to student | SR-05/06 | `test_cases::test_internal_notes_visible_to_staff_only` |
| "poor auditing" | BO3, BR-X1 | R-1 staff denies action; T-3 log edited | SR-15 | `test_audit.py` (12 tests) |
| "inconsistent case management" | BO1, BR-T3 | T-1 invalid state changes | SR-13/14 | `test_cases::test_archive_requires_closed…`, `test_mass_assignment…` |
| same | BR-A3 | E-4 admin reads sensitive content | SR-07 | `test_access_control::test_admin_has_metadata_only…` |
| (implicit) | BR-S2 | T-2 injection / XSS | SR-10/11 | `test_hardening::test_sql_injection…`, `test_stored_xss…` |
| (implicit) | BR-X2 | D-1 flooding | SR-03/20 | `test_hardening::test_rate_limit…`, `test_oversized_request…` |
| (implicit) | BR-A1 | E-1…E-3 privilege escalation | SR-05/13/18 | `test_access_control.py` |
