"""Minimal in-memory stand-in for the parts of ``pymongo`` that MongoStore uses.

It exists because a MongoDB server is not available in every environment (including the one this project was
built in). It lets the *MongoStore code path* (query shapes, $set/$push/$inc/$max, sort/skip/limit, indexes,
error translation) be exercised in CI. It is NOT a MongoDB server: see tests/test_docstore.py, which also runs
the identical contract against a real server when TEST_MONGODB_URI is set.
"""
import copy

# Exceptions raised by the real driver live in the ``pymongo`` package; MongoStore keys off the module name.
ServerSelectionTimeoutError = type("ServerSelectionTimeoutError", (Exception,), {"__module__": "pymongo.errors"})


def _matches(doc, flt):
    for key, want in flt.items():
        have = doc.get(key)
        if isinstance(want, dict):
            for op, arg in want.items():
                assert op == "$ne", f"fake does not support {op}"
                if have == arg:
                    return False
        elif have != want:
            return False
    return True


class _Cursor:
    def __init__(self, docs):
        self._docs = docs

    def sort(self, spec):
        for key, direction in reversed(spec):
            self._docs.sort(key=lambda d, k=key: (d.get(k) is None, d.get(k)), reverse=direction < 0)
        return self

    def skip(self, n):
        self._docs = self._docs[n:]
        return self

    def limit(self, n):
        self._docs = self._docs[:n]
        return self

    def __iter__(self):
        return iter(self._docs)


class _Result:
    def __init__(self, matched=0, deleted=0):
        self.matched_count, self.deleted_count = matched, deleted


class FakeCollection:
    def __init__(self, client):
        self._client = client
        self.docs = []
        self.indexes = []

    def _check(self):
        if self._client.down:
            raise ServerSelectionTimeoutError("fake server is down")

    def create_index(self, keys, **kw):
        self._check()
        self.indexes.append((keys, kw))

    def insert_one(self, doc):
        self._check()
        if any(d.get("id") == doc.get("id") for d in self.docs if "id" in doc):
            raise ValueError("duplicate key")
        self.docs.append(copy.deepcopy(doc))

    def replace_one(self, flt, doc, upsert=False):
        self._check()
        for i, d in enumerate(self.docs):
            if _matches(d, flt):
                self.docs[i] = copy.deepcopy(doc)
                return _Result(1)
        if upsert:
            self.docs.append(copy.deepcopy(doc))
        return _Result(0)

    def find_one(self, flt, projection=None):
        self._check()
        for d in self.docs:
            if _matches(d, flt):
                return copy.deepcopy(d)
        return None

    def find(self, flt, projection=None):
        self._check()
        return _Cursor([copy.deepcopy(d) for d in self.docs if _matches(d, flt)])

    def count_documents(self, flt):
        self._check()
        return sum(1 for d in self.docs if _matches(d, flt))

    def _apply(self, doc, ops):
        for k, v in ops.get("$set", {}).items():
            doc[k] = copy.deepcopy(v)
        for k, v in ops.get("$push", {}).items():
            doc.setdefault(k, []).append(copy.deepcopy(v))
        for k, v in ops.get("$inc", {}).items():
            doc[k] = doc.get(k, 0) + v
        for k, v in ops.get("$max", {}).items():
            doc[k] = max(doc.get(k, v), v)

    def update_one(self, flt, ops, upsert=False):
        self._check()
        for d in self.docs:
            if _matches(d, flt):
                self._apply(d, ops)
                return _Result(1)
        if upsert:
            doc = {k: v for k, v in flt.items() if not isinstance(v, dict)}
            self._apply(doc, ops)
            self.docs.append(doc)
        return _Result(0)

    def find_one_and_update(self, flt, ops, upsert=False, return_document=False):
        self._check()
        self.update_one(flt, ops, upsert=upsert)
        return self.find_one(flt)

    def delete_one(self, flt):
        self._check()
        for i, d in enumerate(self.docs):
            if _matches(d, flt):
                del self.docs[i]
                return _Result(deleted=1)
        return _Result()


class _Admin:
    def __init__(self, client):
        self._client = client

    def command(self, name):
        if self._client.down:
            raise ServerSelectionTimeoutError("fake server is down")
        return {"ok": 1}


class FakeDatabase:
    def __init__(self, client):
        self._client = client
        self._cols = {}

    def __getitem__(self, name):
        return self._cols.setdefault(name, FakeCollection(self._client))


class FakeClient:
    """Stands in for ``pymongo.MongoClient``."""

    def __init__(self):
        self.down = False
        self._dbs = {}
        self.admin = _Admin(self)

    def __getitem__(self, name):
        return self._dbs.setdefault(name, FakeDatabase(self))
