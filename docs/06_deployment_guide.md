# 06 – Deployment Guide

**SSDLC stage:** Deployment. *The Dockerfile and proxy examples below were written but not executed in the build environment; test them in staging.*

## 1. Local / development

```bash
python -m venv .venv && source .venv/bin/activate       # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
playwright install chromium                              # only needed for the browser e2e test (it skips itself if absent)
python -m pytest                                         # 110 tests should pass
flask --app run seed-demo                                # optional demo users + cases (DEMO ONLY)
python run.py                                            # http://127.0.0.1:5000
```

In development the app generates keys into `instance/dev_keys.json` (mode 600) and logs a warning. `instance/` is git-ignored. **Never copy dev keys or demo data into production.**

## 2. Production checklist

### 2.1 Generate and store secrets (once)

```bash
python - <<'EOF'
import secrets
from cryptography.fernet import Fernet
print("SECRET_KEY=" + secrets.token_hex(32))
print("FIELD_ENCRYPTION_KEYS=" + Fernet.generate_key().decode())
print("AUDIT_HMAC_KEY=" + secrets.token_hex(32))
EOF
```

Store the values in a secret manager (or a root-only `EnvironmentFile`), **not** in the repository or on the same volume as backups of the databases. **Losing `FIELD_ENCRYPTION_KEYS` makes case text permanently unreadable** – back the keys up separately from the data.

### 2.2 Environment

| Variable | Purpose |
|---|---|
| `APP_ENV=production` | Enables Secure cookies + HSTS; the app refuses to start if any secret is missing |
| `SECRET_KEY`, `FIELD_ENCRYPTION_KEYS`, `AUDIT_HMAC_KEY` | See above (`FIELD_ENCRYPTION_KEYS` is comma-separated; first key encrypts, all decrypt) |
| `ALLOWED_STUDENT_EMAIL_DOMAIN` | e.g. `leedstrinity.ac.uk` – restricts self-registration |
| `TRUSTED_PROXY_COUNT` | Number of reverse proxies in front (so client IPs in the audit log/rate limiter are correct); leave `0` if none |

### 2.3 Initialise and create the first administrator

```bash
flask --app run init-db
flask --app run create-admin --email it-admin@your-university.ac.uk --name "IT Admin"   # prompts for the password
```

Then sign in, create staff accounts under **Users → Add user** (a one-time temporary password is shown and must be changed at first sign-in).

### 2.4 Run behind TLS

```bash
pip install gunicorn
gunicorn --workers 3 --bind 127.0.0.1:8000 run:app
```

The built-in rate limiter is per-process; with several workers the effective limit multiplies. For multi-worker production use either a shared store (Redis) or enforce limits at the proxy as well (below).

Example nginx server block (TLS certificates not shown):

```nginx
limit_req_zone $binary_remote_addr zone=login:10m rate=10r/m;
server {
  listen 443 ssl http2;
  server_name support.example.ac.uk;
  client_max_body_size 64k;
  location = /login { limit_req zone=login burst=5 nodelay; proxy_pass http://127.0.0.1:8000; include proxy_params; }
  location /        { proxy_pass http://127.0.0.1:8000; include proxy_params; }
}
server { listen 80; server_name support.example.ac.uk; return 301 https://$host$request_uri; }
```
Set `TRUSTED_PROXY_COUNT=1` when using this.

### 2.5 Host hardening

* Run as a dedicated unprivileged user; `instance/` mode `700`, database files `600` (the app sets `600` itself).
* Keep Python and dependencies patched; run `pip-audit` in CI.
* Disable Flask debug mode (the entry point never enables it).
* Ship application logs (stderr) to central logging; alert on `security.csrf_failure`, `security.rate_limited`, `auth.lockout` and `audit.verify` failures.

### 2.6 Backups and verification

* Back up `users.db` and `audit.db` **together** (consistent snapshot, e.g. `sqlite3 file ".backup 'copy'"`) and the MongoDB database (`mongodump --uri "$MONGODB_URI" --db student_support --gzip`) at the same time; encrypted, access-controlled; keep keys elsewhere.
* Run MongoDB with authentication enabled, TLS, and no public port; use a dedicated least-privilege user for the app in `MONGODB_URI`.
* Schedule `flask --app run verify-audit` (exit code 1 on tampering) and alert on failure.
* Restore test at least once per term.

### 2.7 Key rotation

1. Generate a new Fernet key.
2. Set `FIELD_ENCRYPTION_KEYS="NEWKEY,OLDKEY"` and restart. New writes use the new key; old data still decrypts.
3. Re-encrypt old rows (a small script calling `MultiFernet.rotate()` on each `*_enc` column – **not included**, see evaluation report), then remove `OLDKEY`.

### 2.8 Optional: container

```bash
docker build -t student-support .
docker run -p 8000:8000 --env-file prod.env -v ssc-data:/app/instance student-support
```
`prod.env` must contain the three secrets, `APP_ENV=production` and `MONGODB_URI`; put a TLS proxy in front. `docker compose up --build` starts MongoDB and the app together (untested in the authoring environment).

## 3. Data retention and erasure procedure

1. Staff close then **archive** cases per the university retention schedule.
2. An administrator permanently deletes archived cases that have passed retention or that must be erased on a valid request (**admin → case page → Permanent deletion**, typed `DELETE` + password). The action is audited; the audit entry deliberately contains only the case id.
3. Backups continue to hold deleted data until they expire – state this in the privacy notice.
