"""Document store for support cases.

Hybrid persistence (see docs/03_design_document.md):

* SQLite  - identities/credentials (users.db) and the append-only audit trail (audit.db): relational,
            transactional, tamper-evident.
* MongoDB - support cases. A case is naturally one *document* with its replies and internal notes embedded,
            so it is read and updated atomically (``$push``) without joins.

Two interchangeable back-ends implement the same small interface:

* ``MongoStore`` - the real thing, via ``pymongo``. Required in production.
* ``LocalStore`` - an embedded fallback that keeps the same JSON documents in a SQLite file, so the project
                   can be run and demonstrated on a laptop without installing MongoDB.

Sensitive free text (title, description, replies, notes, decision reasons) is encrypted by the application
*before* it reaches either store, so the database never sees plaintext.
"""
import base64
import json
import os
import sqlite3
import threading
from functools import wraps


class StoreUnavailable(RuntimeError):
    """The document database cannot be reached (mapped to an HTTP 503 page)."""


# ----------------------------------------------------------------------------- filter / sort helpers
def _matches(doc, flt):
    """Subset of MongoDB's query language used by the app: equality (None also matches missing) and $ne."""
    for key, want in flt.items():
        have = doc.get(key)
        if isinstance(want, dict):
            for op, arg in want.items():
                if op == "$ne":
                    if have == arg:
                        return False
                else:
                    raise ValueError(f"unsupported operator {op}")
        elif have != want:
            return False
    return True


def _sorted(docs, sort):
    for key, direction in reversed(sort):  # stable multi-key sort
        docs.sort(key=lambda d, k=key: (d.get(k) is None, d.get(k)), reverse=direction < 0)
    return docs


def _jdefault(obj):
    if isinstance(obj, (bytes, bytearray)):
        return {"$bytes": base64.b64encode(bytes(obj)).decode()}
    raise TypeError(f"not serialisable: {type(obj)}")


def _jhook(obj):
    return base64.b64decode(obj["$bytes"]) if set(obj) == {"$bytes"} else obj


# ----------------------------------------------------------------------------- embedded fallback
class LocalStore:
    """JSON documents in SQLite. Same interface as MongoStore; fine for a demo, not for scale."""
    kind = "local"
    label = "Embedded document store (SQLite) - development fallback"

    def __init__(self, path):
        self._path = str(path)
        self._lock = threading.Lock()
        with self._conn() as c:
            c.execute("CREATE TABLE IF NOT EXISTS case_docs (id INTEGER PRIMARY KEY AUTOINCREMENT, doc TEXT NOT NULL)")
        try:
            os.chmod(self._path, 0o600)
        except OSError:
            pass

    def _conn(self):
        return sqlite3.connect(self._path, timeout=10)

    def ping(self):
        return True

    @staticmethod
    def _dump(doc):
        return json.dumps(doc, default=_jdefault)

    def insert(self, doc):
        with self._lock, self._conn() as c:
            cur = c.execute("INSERT INTO case_docs (doc) VALUES ('{}')")
            doc = {**doc, "id": cur.lastrowid}
            c.execute("UPDATE case_docs SET doc = ? WHERE id = ?", (self._dump(doc), doc["id"]))
        return doc["id"]

    def import_doc(self, doc):
        """Insert a document keeping its id (used when migrating legacy data)."""
        with self._lock, self._conn() as c:
            c.execute("INSERT OR REPLACE INTO case_docs (id, doc) VALUES (?, ?)", (doc["id"], self._dump(doc)))

    def get(self, case_id):
        with self._conn() as c:
            row = c.execute("SELECT doc FROM case_docs WHERE id = ?", (case_id,)).fetchone()
        return json.loads(row[0], object_hook=_jhook) if row else None

    def _all(self):
        with self._conn() as c:
            return [json.loads(r[0], object_hook=_jhook) for r in c.execute("SELECT doc FROM case_docs")]

    def find(self, flt, sort, skip, limit):
        docs = _sorted([d for d in self._all() if _matches(d, flt)], sort)
        return docs[skip:skip + limit]

    def count(self, flt):
        return sum(1 for d in self._all() if _matches(d, flt))

    def update(self, case_id, set=None, push=None):  # noqa: A002 - mirrors the Mongo operators
        with self._lock, self._conn() as c:
            row = c.execute("SELECT doc FROM case_docs WHERE id = ?", (case_id,)).fetchone()
            if not row:
                return False
            doc = json.loads(row[0], object_hook=_jhook)
            doc.update(set or {})
            for key, value in (push or {}).items():
                doc.setdefault(key, []).append(value)
            c.execute("UPDATE case_docs SET doc = ? WHERE id = ?", (self._dump(doc), case_id))
        return True

    def delete(self, case_id):
        with self._lock, self._conn() as c:
            return c.execute("DELETE FROM case_docs WHERE id = ?", (case_id,)).rowcount > 0


# ----------------------------------------------------------------------------- MongoDB
def _guard(method):
    """Translate driver failures (pymongo.*) into StoreUnavailable so the UI can show a clean 503."""
    @wraps(method)
    def wrapper(self, *args, **kwargs):
        try:
            return method(self, *args, **kwargs)
        except Exception as exc:  # noqa: BLE001
            if type(exc).__module__.split(".")[0] == "pymongo":
                raise StoreUnavailable("The case database is unavailable.") from exc
            raise
    return wrapper


class MongoStore:
    """Cases as MongoDB documents. ``client`` is a ``pymongo.MongoClient`` (or a test double)."""
    kind = "mongodb"
    label = "MongoDB"

    def __init__(self, client, db_name):
        self._client = client
        self._db = client[db_name]
        self._cases = self._db["cases"]
        self._counters = self._db["counters"]

    @_guard
    def ping(self):
        self._client.admin.command("ping")
        return True

    @_guard
    def ensure_indexes(self):
        self._cases.create_index("id", unique=True)
        self._cases.create_index("student_user_id")
        self._cases.create_index([("status", 1), ("is_archived", 1)])
        self._cases.create_index([("priority_rank", 1), ("updated_at", -1)])

    @_guard
    def _next_id(self):
        doc = self._counters.find_one_and_update(
            {"_id": "cases"}, {"$inc": {"seq": 1}}, upsert=True, return_document=True)  # True == AFTER
        return doc["seq"]

    @_guard
    def insert(self, doc):
        doc = {**doc, "id": self._next_id()}
        self._cases.insert_one(doc)
        return doc["id"]

    @_guard
    def import_doc(self, doc):
        self._cases.replace_one({"id": doc["id"]}, doc, upsert=True)
        self._counters.update_one({"_id": "cases"}, {"$max": {"seq": doc["id"]}}, upsert=True)

    @_guard
    def get(self, case_id):
        return self._cases.find_one({"id": case_id}, {"_id": 0})

    @_guard
    def find(self, flt, sort, skip, limit):
        return list(self._cases.find(flt, {"_id": 0}).sort(sort).skip(skip).limit(limit))

    @_guard
    def count(self, flt):
        return self._cases.count_documents(flt)

    @_guard
    def update(self, case_id, set=None, push=None):  # noqa: A002
        ops = {}
        if set:
            ops["$set"] = set
        if push:
            ops["$push"] = push
        return self._cases.update_one({"id": case_id}, ops).matched_count > 0

    @_guard
    def delete(self, case_id):
        return self._cases.delete_one({"id": case_id}).deleted_count > 0


# ----------------------------------------------------------------------------- factory
def build_store(app):
    """Pick the back-end from configuration. Production must use MongoDB."""
    client = app.config.get("MONGODB_CLIENT")  # injected by tests
    uri = app.config.get("MONGODB_URI")
    if client is None and uri:
        try:
            from pymongo import MongoClient
        except ImportError as exc:
            raise RuntimeError("MONGODB_URI is set but 'pymongo' is not installed (pip install pymongo).") from exc
        client = MongoClient(uri, serverSelectionTimeoutMS=app.config["MONGODB_TIMEOUT_MS"])
    if client is not None:
        store = MongoStore(client, app.config["MONGODB_DB"])
        try:
            store.ping()
            store.ensure_indexes()
        except StoreUnavailable as exc:
            raise RuntimeError(f"Cannot reach MongoDB ({app.config.get('MONGODB_DB')}). "
                               "Check MONGODB_URI and that the server is running.") from exc
        return store
    if app.config["APP_ENV"] == "production" and not app.config.get("ALLOW_LOCAL_STORE"):
        raise RuntimeError("Production requires MongoDB: set MONGODB_URI (and install pymongo).")
    app.logger.warning("MONGODB_URI not set - using the embedded SQLite document store (development fallback). "
                       "Set MONGODB_URI to use MongoDB.")
    return LocalStore(app.config["CASES_DB"])
