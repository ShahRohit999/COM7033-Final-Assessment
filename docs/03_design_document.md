# 03 – Design Document

**SSDLC stage:** Design

## 1. Architecture

A server-rendered Flask application (no client-side JavaScript) using an application-factory, blueprints and a thin repository layer. Persistence is **hybrid**: two SQLite databases hold identity/approval state (`users.db`) and the append-only audit chain (`audit.db`), while support requests are stored as **MongoDB documents** (messages and notes embedded). Without `MONGODB_URI` in development an embedded SQLite document store with the same interface is used; production refuses to start without MongoDB.

```mermaid
flowchart LR
  subgraph TB1["Trust boundary 1 - Untrusted: user device / internet"]
    B[Browser]
  end
  subgraph EDGE["Trust boundary 2 - Edge (production): TLS-terminating reverse proxy"]
    P[nginx / load balancer<br/>TLS, HSTS, X-Forwarded-For]
  end
  subgraph APP["Trust boundary 3 - Application process"]
    H[Hooks: session load, CSRF, forced pw change, headers]
    V[Blueprints: auth / main / cases / admin]
    POL[policy.py + RBAC decorators]
    R[Repositories: users_repo, cases_repo, audit]
    C[security.py: scrypt, Fernet, rate limiter]
  end
  subgraph DATA["Trust boundary 4 - Data stores (owner-only files)"]
    U[(users.db<br/>identity + hashes)]
    K[(MongoDB: cases collection<br/>encrypted free text)]
    A[(audit.db<br/>append-only chain)]
  end
  subgraph SEC["Trust boundary 5 - Secrets"]
    E[[Environment / secret manager<br/>SECRET_KEY, FIELD_ENCRYPTION_KEYS, AUDIT_HMAC_KEY]]
  end
  B -- HTTPS --> P --> H --> V --> POL --> R
  V --> C
  R --> U & K & A
  E -.-> C
```

### Trust boundaries and the controls placed on each

| Boundary | What crosses it | Why it is untrusted | Controls (justification) |
|---|---|---|---|
| **TB1 → TB2/3** Browser ⇄ application | Every request, form field, cookie, header | Fully attacker-controlled | TLS (confidentiality of credentials/cookies); CSRF tokens; strict allow-list validation; output escaping + CSP; request size cap; rate limiting |
| **Authentication boundary** (inside TB3) | Anonymous → identified user | Identity is only a *claim* until proven | scrypt; lockout; generic errors; session regeneration; idle/absolute timeouts; per-request server-side user load so revocation is immediate |
| **Authorisation boundary** (inside TB3) | Identified user → object/operation | A valid user is not entitled to everything | RBAC decorators + central `policy.py` object checks; 404 for foreign student objects; staff/admin may manage all students' requests (every access audited) |
| **TB3 → TB4** Application ⇄ data | SQL, ciphertext | Injection or file theft would bypass app logic | Parameterised SQL only; Mongo queries built from validated scalars (never request objects); separate stores; field-level encryption (data useless without keys); 0600 files |
| **TB3 ⇄ TB5** Application ⇄ secrets | Key material | Keys co-located with data defeat encryption | Keys from environment, never in repo/DB; production refuses to start without them; MultiFernet rotation |
| **Audit boundary** | Events → evidence store | Actors may wish to erase their traces | Separate DB; triggers block UPDATE/DELETE; HMAC chain detects rewrite; fail-closed logging |

## 2. Data flow (level 1)

```mermaid
flowchart TD
  S((Student)) -->|1 register / login| AU[Authentication]
  AU -->|credential check| UD[(users.db)]
  S -->|2 submit / reply / edit| CW[Case workflow]
  ST((Staff)) -->|3 approve students, decide, edit, reply, notes| CW
  AD((Admin)) -->|4 staff/admin accounts, assignment, purge| ADM[Administration]
  CW -->|encrypt then store| CD[(MongoDB cases)]
  CW -->|read identities| UD
  ADM --> UD
  ADM -->|manage + delete| CD
  AU & CW & ADM -->|who/what/when/outcome| AUD[(audit.db)]
  AD -->|5 review / verify| AUD
```

## 3. Data model

```mermaid
erDiagram
  USERS ||--o{ CASES : "student_user_id (logical)"
  USERS ||--o{ CASES : "assigned_staff_id (logical)"
  CASES ||--o{ CASE_MESSAGES : has
  CASES ||--o{ INTERNAL_NOTES : has
  USERS { int id PK; text student_id UK; text email UK; text full_name; text course; text role; text password_hash; int is_active; int must_change_password; int failed_attempts; text locked_until; int token_version }
  CASES { int id PK; int student_user_id; text category; blob title_enc; blob description_enc; text priority; text status; int assigned_staff_id; text submitted_at; text updated_at; int is_archived }
  CASE_MESSAGES { int id PK; int case_id FK; int author_id; text author_role; blob body_enc; text created_at }
  INTERNAL_NOTES { int id PK; int case_id FK; int author_id; blob note_enc; text created_at }
  AUDIT_LOG { int id PK; text ts; int actor_id; text actor_role; text action; text target_type; text target_id; text outcome; text ip; text detail; text prev_hash; text entry_hash }
```

*Relationships to `USERS` are logical only: `USERS` lives in SQLite and `CASES` in MongoDB (SR-09). In MongoDB the messages and notes are arrays embedded in the case document; the ERD shows them as entities for clarity. `USERS` additionally holds `approval_status`, `approval_note`, `approved_by`, `approved_at`; `CASES` holds `decision`, `decision_reason_enc`, `decided_by`, `decided_at`.* The scenario's **Internal Staff Notes** attribute is modelled as a separate table so notes are an append-only history with authorship rather than one editable field. **Last Updated Date**, **Submission Date**, **Case Status**, **Assigned Support**, **Category** map directly; **priority**, **archive flag**, **message thread** and **token_version / lockout fields** are the additional attributes the scenario invites.

## 4. Case lifecycle

```mermaid
stateDiagram-v2
  [*] --> New: student submits
  New --> InProgress: staff reply / staff sets status
  InProgress --> AwaitingStudent: staff needs info
  AwaitingStudent --> InProgress: student replies
  InProgress --> Closed: staff closes / student withdraws
  New --> Closed: student withdraws
  Closed --> Archived: staff/admin archive
  Archived --> Closed: restore
  Archived --> [*]: admin purge (password + typed DELETE)
```

*Staff may set any status (including re-opening a Closed case); every change is audited with before→after values.*

## 5. Access-control matrix

"Staff" and "Admin" are both *staff-like*: they run the student-facing service. Admin additionally governs staff and system data.

| Operation | Student (owner) | Student (other) | Staff | Admin |
|---|---|---|---|---|
| Register (waits for approval) | ✔ | – | – | – |
| Approve / reject student registrations | ✘ | ✘ | ✔ | ✔ |
| Create / edit / disable / reset password for **student** accounts | ✘ | ✘ | ✔ | ✔ |
| Create / edit / disable / reset **staff and admin** accounts | ✘ | ✘ | ✘ | ✔ |
| Submit request | ✔ | – | ✘ | ✘ |
| View request content | ✔ own | ✘ (404) | ✔ all (audited) | ✔ all (audited) |
| Edit request | ✔ only while *New* | ✘ | ✔ any (student notified, audited) | ✔ any |
| Approve / reject request (with reason) | ✘ | ✘ | ✔ | ✔ |
| Reply | ✔ if not Closed/Archived | ✘ | ✔ | ✔ |
| Internal notes (read/write) | ✘ | ✘ | ✔ | ✔ |
| Change status / priority / assignee | ✘ | ✘ | ✔ | ✔ |
| Archive / restore | ✘ | ✘ | ✔ | ✔ |
| Permanently delete | ✘ | ✘ | ✘ | ✔ (step-up) |
| View/verify audit log | ✘ | ✘ | ✘ | ✔ |

## 6. Secure design decisions and alternatives considered

| Decision | Justification (threat/business link) | Alternative and why not chosen |
|---|---|---|
| **Hybrid: SQLite (users, audit) + MongoDB (cases)** | Identities and the tamper-evident audit chain need relational constraints and triggers (SQLite); a support request with an embedded message thread and notes is naturally one document (MongoDB). Separate stores limit blast radius (I-3). Requested by the brief's allowance for SQLite/MongoDB | Single store: simpler, but loses either triggers/constraints or document modelling. Cost accepted: an extra service to secure (auth, TLS, network isolation) |
| **Field-level Fernet encryption** | Protects Restricted text even if DB file/backup leaks; authenticated (tamper-detecting); built-in rotation via MultiFernet | SQLCipher: whole-DB encryption but needs native build; disk encryption alone doesn't protect a stolen app-level backup |
| **scrypt (Werkzeug)** | Memory-hard, resists GPU cracking; per-hash salt | bcrypt/argon2: also good, packages not installable here; argon2id is the preferred upgrade |
| **Server-side user lookup each request + `token_version`** | Deactivation, role change and password change take effect immediately (E-5) | Stateless JWT: cannot revoke without extra machinery |
| **404 for foreign cases** | Prevents enumerating which case numbers exist (I-1) | 403: leaks existence |
| **Staff and admin can manage all requests** | Business requirement: the support team must see, correct and approve every student request and account. Insider risk is controlled by auditing every view/change and by admin-only audit access (E-4) | Metadata-only admin: stronger separation of duties but admins could not resolve problems (earlier design, reversed on request) |
| **Hash-chained audit with DB triggers** | Repudiation/tampering resistance without external SIEM | Plain log table: trivially editable; external WORM storage: better but out of scope |
| **No JavaScript, strict CSP** | Removes entire classes of XSS; small attack surface | SPA: more moving parts |
| **Native CSRF / rate-limit / session code** | Required because extensions were not installable; each is small, isolated and unit-tested | Flask-WTF / Flask-Limiter / Flask-Login: more battle-tested – recommended swap for production (evaluation §5) |
| **Generic login/registration errors** | Stops account enumeration (S-4) | Specific errors: better UX, leaks information |

## 7. Scalability path

MongoDB scales the case store horizontally (replica set). SQLite serialises writers, which is fine for the identity and audit stores at department scale; because all SQL is isolated in `users_repo` and `audit`, moving them to PostgreSQL means re-implementing those two modules; replace the in-memory rate limiter with Redis; run several stateless workers behind the proxy (sessions are signed cookies, so no sticky sessions needed).
