"""Application factory for the Student Support Case Management System."""
import json
import logging
import os
import secrets
from pathlib import Path

from cryptography.fernet import Fernet, MultiFernet
from flask import Flask, g, render_template
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from . import admin, audit, auth, cases, cli, db, docstore, main, people, security
from . import users_repo
from .constants import APP_NAME, CATEGORIES, DECISIONS, PRIORITIES, STATUSES
from .utils import parse_iso

REQUIRED_SECRETS = ("SECRET_KEY", "FIELD_ENCRYPTION_KEYS", "AUDIT_HMAC_KEY")

ERROR_TEXT = {
    400: ("Request rejected", "The request could not be verified. Please go back, reload the page and try again."),
    403: ("Access denied", "You do not have permission to do that."),
    404: ("Not found", "We could not find what you were looking for."),
    405: ("Method not allowed", "That action is not supported."),
    413: ("Request too large", "The submitted data was too large."),
    429: ("Too many requests", "You are doing that too often. Please wait a moment and try again."),
}


def _dev_secrets(instance_path: Path) -> dict:
    """Development convenience only: generate keys once and keep them in instance/ (mode 600)."""
    path = instance_path / "dev_keys.json"
    if path.exists():
        return json.loads(path.read_text())
    keys = {"SECRET_KEY": secrets.token_hex(32),
            "FIELD_ENCRYPTION_KEYS": Fernet.generate_key().decode(),
            "AUDIT_HMAC_KEY": secrets.token_hex(32)}
    instance_path.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(keys, fh)
    return keys


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    env = os.environ.get("APP_ENV", "development")
    app.config.from_mapping(
        APP_ENV=env,
        # Development convenience: auto-seed demo accounts and show them on the login page. Never in production.
        DEMO_MODE=(env != "production" and os.environ.get("SSC_DEMO", "1") != "0"),
        USERS_DB=os.path.join(app.instance_path, "users.db"),
        CASES_DB=os.path.join(app.instance_path, "cases.db"),
        AUDIT_DB=os.path.join(app.instance_path, "audit.db"),
        # Case documents: MongoDB when MONGODB_URI is set, otherwise the embedded fallback (not allowed in production).
        MONGODB_URI=os.environ.get("MONGODB_URI", ""),
        MONGODB_DB=os.environ.get("MONGODB_DB", "student_support"),
        MONGODB_TIMEOUT_MS=3000,
        ALLOW_LOCAL_STORE=os.environ.get("ALLOW_LOCAL_STORE", "0") == "1",
        # New student self-registrations must be approved by staff or an administrator before sign-in.
        STUDENT_APPROVAL_REQUIRED=os.environ.get("STUDENT_APPROVAL_REQUIRED", "1") == "1",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=(env == "production"),
        SESSION_COOKIE_NAME="ssc_session",
        MAX_CONTENT_LENGTH=64 * 1024,
        IDLE_TIMEOUT_MINUTES=20,
        ABSOLUTE_TIMEOUT_HOURS=8,
        MAX_FAILED_LOGINS=5,
        LOCKOUT_MINUTES=15,
        RATELIMIT_ENABLED=True,
        RATE_LIMITS={"login": (10, 300), "register": (5, 3600), "password": (10, 3600),
                     "write": (60, 3600), "admin_action": (60, 300)},
        ALLOWED_STUDENT_EMAIL_DOMAIN=os.environ.get("ALLOWED_STUDENT_EMAIL_DOMAIN", ""),
        TRUSTED_PROXY_COUNT=int(os.environ.get("TRUSTED_PROXY_COUNT", "0")),
    )
    if test_config:
        app.config.update(test_config)

    # --- secrets: environment in production, auto-generated local file in development
    for name in REQUIRED_SECRETS:
        if not app.config.get(name) and os.environ.get(name):
            app.config[name] = os.environ[name]
    missing = [n for n in REQUIRED_SECRETS if not app.config.get(n)]
    if missing:
        if env == "production":
            raise RuntimeError(f"Missing required secrets in production: {', '.join(missing)}")
        dev = _dev_secrets(Path(app.instance_path))
        for name in missing:
            app.config[name] = dev[name]
        app.logger.warning("Using generated DEVELOPMENT keys from instance/dev_keys.json - not for production.")

    # MultiFernet: first key encrypts, all keys decrypt -> supports key rotation.
    keys = [k.strip() for k in app.config["FIELD_ENCRYPTION_KEYS"].split(",") if k.strip()]
    app.extensions["field_cipher"] = MultiFernet([Fernet(k.encode()) for k in keys])

    if app.config["TRUSTED_PROXY_COUNT"] > 0:  # only trust X-Forwarded-* behind a known proxy
        n = app.config["TRUSTED_PROXY_COUNT"]
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=n, x_proto=n, x_host=n)

    logging.basicConfig(level=logging.INFO)
    db.init_app(app)
    app.extensions["case_store"] = docstore.build_store(app)
    security.init_app(app)
    for module in (auth, main, cases, people, admin):
        app.register_blueprint(module.bp)
    cli.init_app(app)

    @app.context_processor
    def inject_demo_accounts():
        """Accounts listed on the login page - only in demo mode and only while they still exist."""
        if not app.config["DEMO_MODE"]:
            return {"demo_accounts": []}
        from .users_repo import get_by_email
        return {"demo_accounts": [(r, e, pw) for r, e, _n, _s, _c, pw in cli.DEMO if get_by_email(e)]}

    @app.template_filter("ref")
    def case_ref(case_id):
        return f"SR-{int(case_id):06d}"

    @app.template_filter("dt")
    def format_dt(value):
        return parse_iso(value).strftime("%d %b %Y, %H:%M UTC") if value else "-"

    @app.context_processor
    def inject():
        user = g.get("user")
        pending = 0
        if user and user["role"] in ("staff", "admin"):
            try:
                pending = users_repo.count_pending_students()
            except Exception:  # noqa: BLE001 - never let a badge break a page
                pending = 0
        return {"app_name": APP_NAME, "current_user": user, "CATEGORIES": CATEGORIES, "STATUSES": STATUSES,
                "PRIORITIES": PRIORITIES, "DECISIONS": DECISIONS, "pending_students": pending}

    @app.errorhandler(docstore.StoreUnavailable)
    def store_down(e):
        app.logger.error("Case database unavailable: %s", e)
        return render_template("errors/error.html", code=503, title="Service temporarily unavailable",
                               message="The case database is not reachable right now. Please try again shortly."), 503

    def render_error(e):
        code = e.code if isinstance(e, HTTPException) else 500
        if isinstance(e, HTTPException) and e.response is not None:
            return e.response
        title, message = ERROR_TEXT.get(code, ("Something went wrong", "An unexpected error occurred."))
        return render_template("errors/error.html", code=code, title=title, message=message), code

    for code in ERROR_TEXT:
        app.register_error_handler(code, render_error)

    @app.errorhandler(500)
    def server_error(e):
        app.logger.exception("Unhandled error")  # details to the log, never to the user
        return render_template("errors/error.html", code=500, title="Something went wrong",
                               message="An unexpected error occurred. It has been logged."), 500

    return app
