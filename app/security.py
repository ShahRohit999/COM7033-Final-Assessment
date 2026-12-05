"""Security controls: field encryption, password hashing, CSRF, rate limiting, sessions, RBAC, headers."""
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from functools import wraps

from cryptography.fernet import InvalidToken
from flask import (abort, current_app, flash, g, redirect, request, session,
                   url_for)
from werkzeug.security import check_password_hash, generate_password_hash

# --------------------------------------------------------------------------- encryption
def encrypt_field(text: str) -> bytes:
    """Encrypt sensitive free text (AES-128-CBC + HMAC via Fernet) before it reaches the database."""
    return current_app.extensions["field_cipher"].encrypt(text.encode("utf-8"))


def decrypt_field(blob) -> str:
    try:
        return current_app.extensions["field_cipher"].decrypt(bytes(blob)).decode("utf-8")
    except InvalidToken:
        current_app.logger.error("Field decryption failed (wrong key or tampered ciphertext)")
        return "[unable to decrypt]"


# --------------------------------------------------------------------------- passwords
def hash_password(password: str) -> str:
    """Salted scrypt hash (memory-hard) via Werkzeug."""
    return generate_password_hash(password, method="scrypt")


def verify_password(stored_hash: str, password: str) -> bool:
    return check_password_hash(stored_hash, password)


_dummy_hash = None


def burn_password_check(password: str) -> None:
    """Spend the same time as a real check so unknown accounts are not distinguishable by timing."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password("timing-equaliser-not-a-real-password")
    check_password_hash(_dummy_hash, password)


# --------------------------------------------------------------------------- CSRF
def get_csrf_token() -> str:
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf"] = token
    return token


def enforce_csrf():
    """Synchroniser-token check on every state-changing request."""
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        expected = session.get("_csrf", "")
        if not expected or not hmac.compare_digest(sent.encode(), expected.encode()):
            from . import audit
            audit.log("security.csrf_failure", "denied", detail=f"endpoint={request.endpoint}")
            abort(400)


# --------------------------------------------------------------------------- rate limiting
class RateLimiter:
    """In-memory sliding-window limiter. Adequate for one process; use Redis for multi-worker deploys."""

    def __init__(self):
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window: int):
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > 10000:  # crude memory bound
                for k in [k for k, q in self._hits.items() if not q or now - q[-1] > window]:
                    del self._hits[k]
            q = self._hits[key]
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= limit:
                return False, int(window - (now - q[0])) + 1
            q.append(now)
            return True, 0


def rate_limit(name: str, per_user: bool = False):
    """Decorator: throttle POSTs for the named policy in config['RATE_LIMITS']."""
    def deco(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if request.method == "POST" and current_app.config.get("RATELIMIT_ENABLED", True):
                limit, window = current_app.config["RATE_LIMITS"][name]
                who = f"u{g.user['id']}" if per_user and g.get("user") else request.remote_addr
                ok, retry = current_app.extensions["rate_limiter"].hit(f"{name}:{who}", limit, window)
                if not ok:
                    from . import audit
                    audit.log("security.rate_limited", "denied", detail=f"policy={name}")
                    resp = current_app.make_response(("Too many requests. Please wait and try again.", 429))
                    resp.headers["Retry-After"] = str(retry)
                    abort(resp)
            return view(*args, **kwargs)
        return wrapper
    return deco


# --------------------------------------------------------------------------- sessions / auth
def load_user():
    """Populate g.user from the server-side user record (so deactivation/role changes bite immediately)."""
    g.user = None
    uid = session.get("uid")
    if uid is None:
        return
    cfg = current_app.config
    now = time.time()
    idle = now - session.get("last_seen", 0) > cfg["IDLE_TIMEOUT_MINUTES"] * 60
    absolute = now - session.get("issued", 0) > cfg["ABSOLUTE_TIMEOUT_HOURS"] * 3600
    if idle or absolute:
        session.clear()
        flash("Your session expired. Please sign in again.", "info")
        return
    from . import users_repo
    user = users_repo.get_user(uid)
    if (user is None or not user["is_active"] or user["approval_status"] != "approved"
            or user["token_version"] != session.get("tv")):
        session.clear()
        return
    session["last_seen"] = now
    g.user = user


def force_password_change():
    user = g.get("user")
    if user and user["must_change_password"] and request.endpoint not in (
            "auth.change_password", "auth.logout", "static"):
        return redirect(url_for("auth.change_password"))


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.get("user") is None:
            flash("Please sign in to continue.", "info")
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapper


def roles_required(*roles):
    """RBAC decorator: deny (and audit) when the signed-in user's role is not permitted."""
    def deco(view):
        @wraps(view)
        @login_required
        def wrapper(*args, **kwargs):
            if g.user["role"] not in roles:
                from . import audit
                audit.log("access.denied", "denied", detail=f"endpoint={request.endpoint}")
                abort(403)
            return view(*args, **kwargs)
        return wrapper
    return deco


# --------------------------------------------------------------------------- response headers
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
       "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


def set_security_headers(resp):
    resp.headers["Content-Security-Policy"] = CSP
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if request.endpoint != "static":
        resp.headers["Cache-Control"] = "no-store"  # never cache case data in browsers/proxies
    if current_app.config.get("SESSION_COOKIE_SECURE"):
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


def init_app(app):
    app.extensions["rate_limiter"] = RateLimiter()
    app.jinja_env.globals["csrf_token"] = get_csrf_token
    app.before_request(load_user)
    app.before_request(enforce_csrf)
    app.before_request(force_password_change)
    app.after_request(set_security_headers)
