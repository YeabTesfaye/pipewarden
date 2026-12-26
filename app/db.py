"""SQLite access. Every query is parameterized."""

from __future__ import annotations

import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

DB_PATH = os.environ.get("DB_PATH", str(Path(tempfile.gettempdir()) / "shop.db"))


def init() -> None:
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, name TEXT UNIQUE)")
        conn.executemany(
            "INSERT OR IGNORE INTO items (name) VALUES (?)",
            [("notebook",), ("pen",), ("backpack",)],
        )


def search(term: str) -> list[dict[str, object]]:
    with closing(sqlite3.connect(DB_PATH)) as conn:
        rows = conn.execute(
            "SELECT id, name FROM items WHERE name LIKE ? ORDER BY id", (f"%{term}%",)
        ).fetchall()
    return [{"id": row[0], "name": row[1]} for row in rows]
