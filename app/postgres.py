import re
import sqlite3
from datetime import datetime

import psycopg


class Row:
    def __init__(self, values, columns):
        self._values = tuple(values)
        self._columns = tuple(columns)

    def _value(self, index):
        value = self._values[index]
        if self._columns[index] in {"created_at", "last_login_at"} and isinstance(value, datetime):
            return value.isoformat(sep=" ")
        return value

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._value(key)
        try:
            index = self._columns.index(key)
        except ValueError:
            raise KeyError(key) from None
        return self._value(index)

    def __iter__(self):
        for index in range(len(self._values)):
            yield self._value(index)

    def __len__(self):
        return len(self._values)

    def keys(self):
        return self._columns


def to_postgres_sql(sql):
    statement = sql.strip().rstrip(";")
    if re.match(r"INSERT\s+OR\s+IGNORE\s+INTO\s+rate_limits\b", statement, re.IGNORECASE):
        statement = re.sub(
            r"^INSERT\s+OR\s+IGNORE\s+INTO",
            "INSERT INTO",
            statement,
            count=1,
            flags=re.IGNORECASE,
        )
        statement += " ON CONFLICT (key) DO NOTHING"
    if re.search(r"\brate_limits\b", statement, re.IGNORECASE):
        statement = re.sub(r"\bkey\b", '"key"', statement, flags=re.IGNORECASE)
        statement = re.sub(r"\bwindow\b", '"window"', statement, flags=re.IGNORECASE)
    statement = statement.replace("datetime('now', '-7 days')", "(CURRENT_TIMESTAMP - INTERVAL '7 days')")
    statement = statement.replace("datetime('now', '-30 days')", "(CURRENT_TIMESTAMP - INTERVAL '30 days')")
    statement = statement.replace("?", "%s")
    if re.match(r"INSERT\s+INTO\s+(users|scans)\b", statement, re.IGNORECASE) and "RETURNING" not in statement.upper():
        statement += " RETURNING id"
    return statement


class PostgresCursor:
    def __init__(self, cursor):
        self._cursor = cursor
        self.lastrowid = None
        self.rowcount = -1

    def execute(self, sql, params=None):
        statement = to_postgres_sql(sql)
        try:
            self._cursor.execute(statement, params or ())
        except psycopg.errors.UniqueViolation as exc:
            raise sqlite3.IntegrityError(str(exc)) from exc
        self.rowcount = self._cursor.rowcount
        if re.match(r"INSERT\s+INTO\s+(users|scans)\b", statement, re.IGNORECASE):
            row = self._cursor.fetchone()
            if row:
                self.lastrowid = row[0]
        return self

    def _row(self, row):
        if row is None:
            return None
        columns = [column.name if hasattr(column, "name") else column[0] for column in self._cursor.description or ()]
        return Row(row, columns)

    def fetchone(self):
        return self._row(self._cursor.fetchone())

    def fetchall(self):
        return [self._row(row) for row in self._cursor.fetchall()]


class PostgresDatabase:
    def __init__(self, database_url):
        self.connection = psycopg.connect(database_url)

    def execute(self, sql, params=None):
        return PostgresCursor(self.connection.cursor()).execute(sql, params)

    def executescript(self, script):
        cursor = self.connection.cursor()
        for statement in script.split(";"):
            if statement.strip():
                cursor.execute(statement)

    def commit(self):
        self.connection.commit()

    def rollback(self):
        self.connection.rollback()

    def close(self):
        self.connection.close()
