"""Synchronous DB-API compatibility layer for Flask on Cloudflare Workers.

Cloudflare's D1 binding is asynchronous. Flask views are WSGI/synchronous, so
Cloudflare's documented Pyodide run_sync bridge is used at the boundary.
"""
import sqlite3

from pyodide.ffi import run_sync


def _plain(value):
    try:
        return value.to_py()
    except (AttributeError, TypeError):
        return value


class D1Row:
    def __init__(self, values):
        self._values = dict(values)

    def __getitem__(self, key):
        if isinstance(key, int):
            return tuple(self._values.values())[key]
        return self._values[key]

    def __iter__(self):
        return iter(self._values.values())

    def __len__(self):
        return len(self._values)

    def keys(self):
        return self._values.keys()


class D1Cursor:
    def __init__(self, database):
        self.database = database
        self.lastrowid = None
        self.rowcount = -1
        self._rows = []

    def execute(self, sql, params=None):
        statement = self.database.binding.prepare(sql)
        values = tuple(params or ())
        if values:
            statement = statement.bind(*values)
        try:
            result = _plain(run_sync(statement.run()))
        except Exception as exc:
            message = str(exc)
            if "UNIQUE constraint failed" in message or "constraint failed" in message.lower():
                raise sqlite3.IntegrityError(message) from exc
            raise

        if not isinstance(result, dict):
            result = _plain(result)
        rows = _plain(result.get("results", [])) or []
        self._rows = [D1Row(_plain(row)) for row in rows]
        meta = _plain(result.get("meta", {})) or {}
        self.lastrowid = meta.get("last_row_id")
        self.rowcount = meta.get("changes", -1)
        return self

    def fetchone(self):
        return self._rows.pop(0) if self._rows else None

    def fetchall(self):
        rows, self._rows = self._rows, []
        return rows

    def __iter__(self):
        return iter(self.fetchall())


class D1Database:
    def __init__(self, binding):
        self.binding = binding

    def execute(self, sql, params=None):
        return D1Cursor(self).execute(sql, params)

    def executescript(self, script):
        cursor = None
        for statement in script.split(";"):
            if statement.strip():
                cursor = self.execute(statement)
        return cursor

    def commit(self):
        # D1 commits each prepared statement when run() succeeds.
        return None

    def rollback(self):
        # D1 statements are individually atomic; callers do not use multi-
        # statement transactions in this application's current DB layer.
        return None

    def close(self):
        return None
