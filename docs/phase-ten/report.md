# Phase 10 – Free Hosting and PostgreSQL Migration

## Status

Implemented local PostgreSQL support, a safe SQLite-to-PostgreSQL migration utility, and a Render Free Blueprint. No cloud resource was created, no payment method was added, no application was deployed publicly, and no previous PR or Cloudflare setting was changed.

## Changed files

- `app/db.py`: added PostgreSQL schema initialization while preserving SQLite behavior.
- `app/postgres.py`: added PostgreSQL connection, SQL translation, row compatibility, and insert ID handling.
- `app/__init__.py`: added `DATABASE_URL` configuration and requires an explicit `SECRET_KEY` when it is used.
- `app/auth.py`: made email lookup case-insensitive for migrated PostgreSQL accounts.
- `scripts/migrate_sqlite_to_postgres.py`: copies users, scans, and rate limits into an empty PostgreSQL database, preserves IDs/timestamps, resets sequences, and refuses non-empty destinations.
- `tests/test_postgres.py`: added SQL, row, migration, Render Free, and optional real PostgreSQL connection tests.
- `render.yaml`: changed to the free plan, removed the persistent disk, and replaced the SQLite path with `DATABASE_URL`.
- `requirements.txt`: added `psycopg[binary]`.
- `.env.example` and `README.md`: documented configuration, migration, backup, restore, and free-tier limitations.

## Verified results

- `.venv/bin/pytest -q`: **47 passed, 1 skipped**.
- The skipped test is the real PostgreSQL connection test because `TEST_POSTGRES_DSN` is not configured.
- Migration tests use a fake PostgreSQL connection to verify copying, commit, non-empty destination refusal, and rollback; they are not a real PostgreSQL server test.
- Existing registration, login, scan, EML/TXT upload, history, PDF, CSV, CSRF, session, and SQLite persistence tests remain passing.
- Bandit: no findings.
- pip-audit: no known vulnerabilities.
- pip check: no broken requirements.
- Python compilation and `git diff --check`: passed.
- `render.yaml`: parsed successfully and checked for compatibility with the official Render schema fields.
- Gunicorn configuration check for `wsgi:app`: passed locally without starting a public service.

## Free-tier constraints

- Render Free has an ephemeral filesystem, no persistent disk, and spins down after inactivity. Therefore `DATABASE_URL` and `SECRET_KEY` must be supplied as environment secrets; user data must not depend on `instance` files.
- Render Free usage limits can suspend service or disable new builds if exceeded, especially without a payment method.
- Neon Free Postgres is listed at $0/month with project compute/storage/egress allowances. Its AI Gateway payment-card requirement is separate and was not used. Free-tier limits can suspend compute or requests; scheduled backups are not included.
- No actual invoice or deployed free-tier usage was observed.

## Cost and unverified items

The **planned** monthly cost is **0 SAR** only while both services remain within their free allowances and no paid upgrade or payment method is added. The **actual monthly cost is not verified**, because no Render or Neon resource was created and no deployment or billing test was performed.

Real PostgreSQL connection, real SQLite-to-PostgreSQL migration, PostgreSQL restart persistence, and PostgreSQL backup/restore remain unverified. Cloudflare and Mistral were not changed or retested in this phase; their previous blockers remain open.

## Required before production use

1. Create only an approved free Neon project and provide `DATABASE_URL` through a secure secret manager.
2. Set `TEST_POSTGRES_DSN` to a disposable PostgreSQL database and run the real connection and migration tests.
3. Test Render Free deployment, spin-down/restart, sessions, and all user flows.
4. Test `pg_dump`/`pg_restore` on a disposable database and verify backups.
5. Confirm free-tier limits and that no payment method or paid resource is required.
