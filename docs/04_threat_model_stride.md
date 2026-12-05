# 04 – STRIDE Threat Model

Applied to the data-flow diagram and trust boundaries in `03_design_document.md`. "Test" references are in `tests/`.

## Spoofing (identity)

| ID | Threat | Business impact | Mitigation (SR) | Test |
|---|---|---|---|---|
| S-1 | Password guessing / credential stuffing against login | Account takeover → case disclosure | scrypt, 12-char policy, per-IP rate limit, per-account lockout (SR-01/02/03) | `test_account_lockout_after_repeated_failures`, `test_rate_limit_on_login_returns_429` |
| S-2 | Session fixation / hijack | Impersonation | New session on login, HttpOnly + SameSite (+Secure in prod), idle & absolute timeouts, revocation via `token_version` (SR-04) | `test_session_is_regenerated_on_login`, `test_idle_and_absolute_session_timeouts`, `test_password_change_invalidates_other_sessions` |
| S-3 | Self-registered user claims to be staff | Privilege gain | `role` never read from forms; staff only created by admins (SR-13) | `test_register_cannot_choose_role` |
| S-4 | Account enumeration via error messages/timing | Targeted attacks | Identical failure messages, dummy hash on unknown user, generic duplicate-registration message | `test_login_failures_are_indistinguishable`, `test_register_rejects_weak_password_and_duplicates_generically` |
| S-5 | Registering with another student's ID | Fraudulent requests | Optional email-domain restriction; **residual** – no email verification (R-9) | `test_registration_password_mismatch_and_domain` |

## Tampering (integrity)

| ID | Threat | Mitigation | Test |
|---|---|---|---|
| T-1 | Mass assignment: student posts `status=Closed`, `assigned_staff_id`, `role` | Views read only whitelisted fields (SR-13) | `test_mass_assignment_cannot_set_status_or_assignee` |
| T-2 | SQL injection via login, filters, text fields | Parameterised queries, whitelist validation, DB CHECK constraints (SR-10) | `test_sql_injection_payloads_are_inert` |
| T-3 | Editing/deleting audit rows to hide actions | Triggers + HMAC chain; verification page and CLI (SR-15) | `test_database_triggers_block…`, `test_tampering_with_an_entry_is_detected`, `test_deleting_an_entry_is_detected`, `test_forged_hash_without_key_is_detected` |
| T-4 | Direct modification of encrypted case data | Fernet is authenticated: altered ciphertext fails to decrypt | `test_tampered_ciphertext_is_rejected` |
| T-5 | CSRF – attacker site makes a logged-in user change state | Synchroniser token on all POSTs; SameSite=Lax; POST-only mutations (SR-12) | `test_csrf_required_on_all_posts` |
| T-6 | Student rewrites request after staff have acted | `can_edit_request` only while *New* (SR-14) | `test_student_can_edit_only_while_new` |
| T-7 | Invalid workflow transitions (archive an open case) | Server-side rules + CHECK constraints | `test_archive_requires_closed_and_blocks_changes` |

## Repudiation

| ID | Threat | Mitigation | Test |
|---|---|---|---|
| R-1 | Staff deny viewing/changing a case | Every view/change logged with actor, role, IP, time, outcome (SR-15) | `test_case_access_and_changes_are_attributed` |
| R-2 | Admin denies changing a role/disabling a user | `user.*` events with before→after detail | `test_admin_user_management_is_audited` |
| R-3 | Student denies submitting/withdrawing | `case.create`, `case.withdraw`, `case.reply` events | `test_full_support_journey…` |
| R-4 | Failed/blocked attempts disappear | `denied`/`failure` outcomes and CSRF/rate-limit events logged | `test_denied_attempts_are_logged`, `test_csrf_failures_are_logged` |

## Information disclosure

| ID | Threat | Mitigation | Test |
|---|---|---|---|
| I-1 | IDOR – student changes case id in URL | Object-level policy; 404 (SR-06) | `test_student_cannot_access_another_students_case` |
| I-2 | Internal notes shown to student | Notes only rendered/queried for staff role | `test_internal_notes_visible_to_staff_only` |
| I-3 | Database/backup theft | Field encryption, separate DBs, 0600 permissions (SR-08/09) | `test_case_text_is_encrypted_at_rest`, `test_database_files_are_owner_only`, `test_separate_databases…` |
| I-4 | Stack traces / SQL errors shown | Generic error handlers; details only in server log (SR-16) | `test_error_pages_do_not_leak_internals` |
| I-5 | Sensitive pages cached by browser/proxy | `Cache-Control: no-store` (SR-17) | `test_security_headers_present` |
| I-6 | XSS steals session / reads page | Autoescape, CSP `script-src 'self'`, HttpOnly cookie (SR-11) | `test_stored_xss_is_escaped_everywhere`, `test_no_inline_scripts_or_styles_in_pages` |
| I-7 | Case content leaks via audit log | Audit stores ids/outcomes only | `test_audit_never_contains_case_content_or_credentials` |
| I-8 | Staff/admin over-reach into content (accepted: they must manage requests) | Every view/change audited; only admins read the audit; residual risk R-4 | `test_case_access_and_changes_are_attributed` |
| I-10 | NoSQL operator injection (`{"$ne":..}`, `field[$gt]=`) alters a MongoDB query | Queries built only from validated scalars/ints/allow-listed values; ids parsed as integers | `test_nosql_safety.py` (both backends) |
| I-9 | Password disclosure | scrypt hashes; never logged or shown after the one-time temporary password | `test_passwords_never_stored_in_clear` |

## Denial of service

| ID | Threat | Mitigation | Test |
|---|---|---|---|
| D-1 | Login/registration flooding (and CPU burn through hashing) | Per-IP sliding-window limits; password length cap (SR-03/20) | `test_rate_limit_on_login_returns_429` |
| D-2 | Huge request bodies | `MAX_CONTENT_LENGTH` 64 KB, field limits | `test_oversized_request_rejected` |
| D-3 | Spamming case creation | Per-user write limit | `test_rate_limit_on_case_creation_is_per_user` |
| D-4 | Attacker locks a victim out by failing logins | Temporary (15 min) lock; **residual** accepted trade-off | – (documented) |
| D-5 | Pagination abuse (`page=99999999`) | Clamped, validated | `test_pagination_and_filters_are_robust` |

## Elevation of privilege

| ID | Threat | Mitigation | Test |
|---|---|---|---|
| E-1 | Student calls staff/admin endpoints directly | `roles_required`, denial audited (SR-05) | `test_student_cannot_use_staff_actions`, `test_non_admins_cannot_reach_admin_area` |
| E-2 | Staff reach admin functions | same | same |
| E-3 | Role tampering in forms | Server ignores client-supplied role on registration/case routes | `test_register_cannot_choose_role` |
| E-4 | Student or staff escalates to admin-only functions (staff accounts, audit, purge) | `roles_required`; student/staff get 403 | `test_non_admins_cannot_reach_admin_area`, `test_staff_cannot_use_admin_user_management` |
| E-5 | Stale session keeps old privileges | `token_version` bump on role/active/password change | `test_role_change_takes_effect_immediately`, `test_disabling_user_ends_their_session` |
| E-6 | Admin locks themselves out / removes last admin | Self-modification blocked (SR-18) | `test_admin_cannot_disable_or_demote_self` |
| E-7 | Admin mass-deletes data | Step-up auth + archived-only + audit (SR-19) | `test_admin_purge_requires_archive_confirmation_and_password` |

## Threat-to-requirement summary

Every threat above maps to at least one SR in `01_requirements_specification.md` §5 and at least one automated test, except D-4, which is an accepted residual risk (S-5 is only partly mitigated) discussed in `07_evaluation_report.md`.
