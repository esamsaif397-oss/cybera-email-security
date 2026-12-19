import argparse
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import psycopg

from app.db import POSTGRES_SCHEMA


TABLES = {
    "users": (
        "id",
        "name",
        "email",
        "password_hash",
        "created_at",
        "last_login_at",
        "verified",
        "session_version",
        "verification_token_hash",
        "reset_token_hash",
    ),
    "scans": (
        "id",
        "user_id",
        "subject",
        "sender_name",
        "sender_email",
        "domain",
        "content",
        "result",
        "risk_level",
        "risk_score",
        "analysis_json",
        "links_json",
        "message_status",
        "created_at",
    ),
    "rate_limits": ("key", "window", "count"),
}

TABLE_STATEMENTS = {
    "users": {
        "select": "SELECT id, name, email, password_hash, created_at, last_login_at, verified, session_version, verification_token_hash, reset_token_hash FROM users",
        "insert": "INSERT INTO users (id, name, email, password_hash, created_at, last_login_at, verified, session_version, verification_token_hash, reset_token_hash) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        "count": "SELECT COUNT(*) FROM users",
        "setval": "SELECT setval(pg_get_serial_sequence('users', 'id'), COALESCE(MAX(id), 1), COUNT(*) > 0) FROM users",
    },
    "scans": {
        "select": "SELECT id, user_id, subject, sender_name, sender_email, domain, content, result, risk_level, risk_score, analysis_json, links_json, message_status, created_at FROM scans",
        "insert": "INSERT INTO scans (id, user_id, subject, sender_name, sender_email, domain, content, result, risk_level, risk_score, analysis_json, links_json, message_status, created_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        "count": "SELECT COUNT(*) FROM scans",
        "setval": "SELECT setval(pg_get_serial_sequence('scans', 'id'), COALESCE(MAX(id), 1), COUNT(*) > 0) FROM scans",
    },
    "rate_limits": {
        "select": "SELECT \"key\", \"window\", count FROM rate_limits",
        "insert": "INSERT INTO rate_limits (\"key\", \"window\", count) VALUES (%s, %s, %s)",
        "count": "SELECT COUNT(*) FROM rate_limits",
    },
}


def adapt_value(column, value):
    if column not in {"created_at", "last_login_at"}:
        return value
    if value in (None, ""):
        return None
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    return value


def copy_table(source, cursor, table, columns):
    rows = source.execute(TABLE_STATEMENTS[table]["select"]).fetchall()
    if not rows:
        return 0
    values = [tuple(adapt_value(column, row[column]) for column in columns) for row in rows]
    cursor.executemany(TABLE_STATEMENTS[table]["insert"], values)
    return len(rows)


def migrate(source_path, database_url):
    source_path = Path(source_path)
    if not source_path.is_file():
        raise FileNotFoundError(f"Database not found: {source_path}")
    source = sqlite3.connect(source_path)
    source.row_factory = sqlite3.Row
    connection = psycopg.connect(database_url)
    try:
        with connection.cursor() as cursor:
            for statement in POSTGRES_SCHEMA.split(";"):
                if statement.strip():
                    cursor.execute(statement)
            for table in TABLES:
                cursor.execute(TABLE_STATEMENTS[table]["count"])
                if cursor.fetchone()[0]:
                    raise RuntimeError("Destination tables must be empty; no data was changed")
            counts = {
                table: copy_table(source, cursor, table, columns)
                for table, columns in TABLES.items()
            }
            for table in ("users", "scans"):
                cursor.execute(TABLE_STATEMENTS[table]["setval"])
        connection.commit()
        return counts
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
        source.close()


def main():
    parser = argparse.ArgumentParser(description="Copy a SQLite Cybera database into an empty PostgreSQL database")
    parser.add_argument("source")
    parser.add_argument("--database-url", default=os.environ.get("DATABASE_URL"))
    args = parser.parse_args()
    if not args.database_url:
        parser.error("Set DATABASE_URL or pass --database-url")
    try:
        counts = migrate(args.source, args.database_url)
    except RuntimeError as exc:
        parser.exit(1, f"Migration failed: {exc}\n")
    except (OSError, sqlite3.Error, ValueError) as exc:
        parser.exit(1, f"Migration failed: {exc}\n")
    except Exception as exc:
        parser.exit(1, f"Migration failed ({type(exc).__name__}); DATABASE_URL was not logged.\n")
    for table, count in counts.items():
        print(f"{table}: {count}")


if __name__ == "__main__":
    main()
