import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import psycopg
import pytest
import yaml

from app import create_app
from app.db import SCHEMA
from app.postgres import Row, PostgresCursor, to_postgres_sql
from scripts import migrate_sqlite_to_postgres as migration
from scripts.migrate_sqlite_to_postgres import adapt_value, copy_table


def test_postgres_sql_translation():
    rate_limit = to_postgres_sql("INSERT OR IGNORE INTO rate_limits (key, window, count) VALUES (?, ?, 0)")
    assert rate_limit.startswith("INSERT INTO rate_limits")
    assert 'ON CONFLICT ("key") DO NOTHING' in rate_limit
    assert '"window"' in rate_limit
    assert "%s" in rate_limit
    weekly = to_postgres_sql("SELECT * FROM scans WHERE created_at >= datetime('now', '-7 days')")
    assert "CURRENT_TIMESTAMP - INTERVAL '7 days'" in weekly
    insert = to_postgres_sql("INSERT INTO users (name, email) VALUES (?, ?)")
    assert insert.endswith("RETURNING id")
    assert "VALUES (%s, %s)" in insert


def test_postgres_row_supports_names_indexes_and_timestamps():
    row = Row(
        (1, datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc), "User"),
        ("id", "created_at", "name"),
    )
    assert row["id"] == 1
    assert row[0] == 1
    assert row["name"] == "User"
    assert row["created_at"] == "2026-01-02 03:04:05+00:00"
    assert row[1] == "2026-01-02 03:04:05+00:00"


def test_postgres_cursor_returns_insert_id():
    class Cursor:
        description = [("id",)]
        rowcount = 1

        def execute(self, sql, params):
            self.sql = sql
            self.params = params

        def fetchone(self):
            return (42,)

    cursor = PostgresCursor(Cursor())
    result = cursor.execute("INSERT INTO users (name, email) VALUES (?, ?)", ("User", "user@example.com"))
    assert result.lastrowid == 42
    assert result._cursor.sql.endswith("RETURNING id")


def test_migration_value_and_copy_helpers():
    value = adapt_value("created_at", "2026-01-02 03:04:05")
    assert value.tzinfo == timezone.utc
    assert adapt_value("last_login_at", "") is None

    class Source:
        def execute(self, sql):
            return self

        def fetchall(self):
            return [{"id": 1, "name": "User"}]

    class Cursor:
        def __init__(self):
            self.calls = []

        def executemany(self, sql, values):
            self.calls.append((sql, values))

    cursor = Cursor()
    assert copy_table(Source(), cursor, "users", ("id", "name")) == 1
    assert cursor.calls[0][1] == [(1, "User")]
    assert "INSERT INTO users" in cursor.calls[0][0]


def make_sqlite_database(path):
    connection = sqlite3.connect(path)
    connection.executescript(SCHEMA)
    cursor = connection.execute(
        "INSERT INTO users (name, email, password_hash, verified) VALUES (?, ?, ?, ?)",
        ("User", "user@example.com", "hash", 1),
    )
    user_id = cursor.lastrowid
    connection.execute(
        "INSERT INTO scans (user_id, subject, result, risk_level, risk_score, analysis_json, links_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (user_id, "Subject", "safe", "low", 0, "{}", "[]"),
    )
    connection.commit()
    connection.close()


class FakePostgresCursor:
    def __init__(self, counts):
        self.counts = counts
        self.result = []
        self.inserted = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def execute(self, sql):
        self.result = []
        if sql.startswith("SELECT COUNT(*) FROM "):
            table = sql.rsplit(" ", 1)[-1]
            self.result = [(self.counts[table],)]

    def fetchone(self):
        return self.result.pop(0) if self.result else None

    def executemany(self, sql, values):
        self.inserted.append((sql, values))


class FakePostgresConnection:
    def __init__(self, counts):
        self.fake_cursor = FakePostgresCursor(counts)
        self.committed = False
        self.rolled_back = False
        self.closed = False

    def cursor(self):
        return self.fake_cursor

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True

    def close(self):
        self.closed = True


def test_sqlite_migration_copies_rows_and_commits(tmp_path, monkeypatch):
    source = tmp_path / "source.sqlite"
    make_sqlite_database(source)
    connection = FakePostgresConnection({"users": 0, "scans": 0, "rate_limits": 0})
    monkeypatch.setattr(migration.psycopg, "connect", lambda url: connection)
    counts = migration.migrate(source, "postgresql://example.invalid/cybera")
    assert counts == {"users": 1, "scans": 1, "rate_limits": 0}
    assert len(connection.fake_cursor.inserted) == 2
    assert connection.committed
    assert not connection.rolled_back
    assert connection.closed


def test_sqlite_migration_refuses_nonempty_destination(tmp_path, monkeypatch):
    source = tmp_path / "source.sqlite"
    make_sqlite_database(source)
    connection = FakePostgresConnection({"users": 1, "scans": 0, "rate_limits": 0})
    monkeypatch.setattr(migration.psycopg, "connect", lambda url: connection)
    with pytest.raises(RuntimeError, match="must be empty"):
        migration.migrate(source, "postgresql://example.invalid/cybera")
    assert connection.rolled_back
    assert not connection.committed
    assert connection.closed


def test_render_free_uses_external_database_without_disk():
    service = yaml.safe_load(Path("render.yaml").read_text(encoding="utf-8"))["services"][0]
    assert service["plan"] == "free"
    assert "disk" not in service
    env = {item["key"]: item for item in service["envVars"]}
    assert env["DATABASE_URL"] == {"key": "DATABASE_URL", "sync": False}
    assert env["REQUIRE_POSTGRES"] == {"key": "REQUIRE_POSTGRES", "value": "1"}
    assert env["SECRET_KEY"]["sync"] is False
    assert "DATABASE" not in env


def test_postgres_required_without_database_url():
    with pytest.raises(RuntimeError, match="DATABASE_URL"):
        create_app({
            "TESTING": True,
            "SECRET_KEY": "test-secret",
            "REQUIRE_POSTGRES": True,
            "APP_ENV": "production",
        })


def test_postgres_requires_an_explicit_secret_key():
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app({
            "TESTING": True,
            "DATABASE_URL": "postgresql://localhost/cybera_test",
            "APP_ENV": "production",
        })


def test_postgres_connection_if_configured():
    database_url = os.environ.get("TEST_POSTGRES_DSN")
    if not database_url:
        pytest.skip("Set TEST_POSTGRES_DSN to a disposable PostgreSQL database")
    with psycopg.connect(database_url) as connection:
        assert connection.execute("SELECT 1").fetchone()[0] == 1
