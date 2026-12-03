"""Tamper-evident audit trail.

Each row stores HMAC-SHA256(key, prev_hash + row fields). Rows form a chain: editing, deleting or
re-ordering any row breaks verification from that point on. SQLite triggers (see db.py) additionally
reject UPDATE/DELETE. Entries record *who/what/when/outcome* but never case content (data minimisation).
"""
import hashlib
import hmac
import json
import re

from flask import current_app, g, has_request_context, request

from .db import get_db
from .utils import now_iso

GENESIS = "0" * 64
_AUTO = object()
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _hash(prev: str, fields: list) -> str:
    key = current_app.config["AUDIT_HMAC_KEY"].encode()
    message = json.dumps([prev, *fields], separators=(",", ":"))
    return hmac.new(key, message.encode(), hashlib.sha256).hexdigest()


def log(action, outcome="success", *, target_type=None, target_id=None, detail=None, actor=_AUTO):
    """Append an audit entry. Failures propagate (fail closed): no audit, no action."""
    if actor is _AUTO:
        actor = g.get("user") if has_request_context() else None
    ip = request.remote_addr if has_request_context() else "cli"
    detail = _CONTROL.sub(" ", detail)[:500] if detail else None
    db = get_db("audit")
    db.execute("BEGIN IMMEDIATE")  # serialise writers so the chain stays linear
    try:
        row = db.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["entry_hash"] if row else GENESIS
        fields = [now_iso(), actor["id"] if actor else None, actor["role"] if actor else None, action,
                  target_type, None if target_id is None else str(target_id), outcome, ip, detail]
        db.execute(
            "INSERT INTO audit_log (ts, actor_id, actor_role, action, target_type, target_id, outcome, ip,"
            " detail, prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (*fields, prev, _hash(prev, fields)))
        db.commit()
    except Exception:
        db.rollback()
        raise


def verify_chain():
    """Recompute every hash. Returns (ok, entries_checked, first_bad_id_or_None)."""
    db = get_db("audit")
    prev, count = GENESIS, 0
    for r in db.execute("SELECT * FROM audit_log ORDER BY id"):
        fields = [r["ts"], r["actor_id"], r["actor_role"], r["action"], r["target_type"],
                  r["target_id"], r["outcome"], r["ip"], r["detail"]]
        if r["prev_hash"] != prev or not hmac.compare_digest(r["entry_hash"], _hash(prev, fields)):
            return False, count, r["id"]
        prev, count = r["entry_hash"], count + 1
    return True, count, None


def list_entries(*, action=None, outcome=None, limit=25, offset=0):
    where, params = [], []
    if action:
        where.append("action = ?")
        params.append(action)
    if outcome:
        where.append("outcome = ?")
        params.append(outcome)
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    db = get_db("audit")
    total = db.execute(f"SELECT COUNT(*) FROM audit_log {clause}", params).fetchone()[0]
    rows = db.execute(f"SELECT * FROM audit_log {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                      [*params, limit, offset]).fetchall()
    return rows, total


def distinct_actions():
    return [r[0] for r in get_db("audit").execute("SELECT DISTINCT action FROM audit_log ORDER BY action")]
