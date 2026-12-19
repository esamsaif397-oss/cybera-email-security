import argparse
import sqlite3
from contextlib import closing
from pathlib import Path


def backup_database(source, destination):
    source_path = Path(source)
    destination_path = Path(destination)
    if not source_path.is_file():
        raise FileNotFoundError(f"Database not found: {source_path}")
    if destination_path.exists():
        raise FileExistsError(f"Backup already exists: {destination_path}")
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(source_path)) as source_db, closing(sqlite3.connect(destination_path)) as destination_db:
        source_db.backup(destination_db)
    return destination_path


def main():
    parser = argparse.ArgumentParser(description="Create a consistent SQLite backup")
    parser.add_argument("source")
    parser.add_argument("destination")
    args = parser.parse_args()
    try:
        path = backup_database(args.source, args.destination)
    except (OSError, sqlite3.Error) as exc:
        parser.exit(1, f"Backup failed: {exc}\n")
    print(path)


if __name__ == "__main__":
    main()
