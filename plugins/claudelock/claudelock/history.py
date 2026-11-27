"""Bounded local interception history shared by proxy and hook processes."""

import logging
import os
import sqlite3
import time
from contextlib import closing

from . import util

LIMIT = 100
FILENAME = "interceptions.sqlite3"
SCHEMA = """
    CREATE TABLE IF NOT EXISTS interceptions (
        id INTEGER PRIMARY KEY, ts REAL NOT NULL, source TEXT NOT NULL,
        target TEXT NOT NULL, reason TEXT NOT NULL
    )
"""


def record(source: str, target: str, reason: str) -> None:
    try:
        path = os.path.join(util.ensure_home(), FILENAME)
        # SQLite inherits the file's mode for its transaction journal.
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))
        with closing(sqlite3.connect(path, timeout=0.5)) as db, db:
            db.execute(SCHEMA)
            db.execute(
                "INSERT INTO interceptions (ts, source, target, reason) VALUES (?, ?, ?, ?)",
                (time.time(), source, target[:300], reason[:1024]),
            )
            db.execute("DELETE FROM interceptions WHERE id <= last_insert_rowid() - ?", (LIMIT,))
    except (OSError, sqlite3.Error, UnicodeError) as exc:
        # Logging failures must never change the proxy or hook decision.
        logging.getLogger("claudelock").warning("拦截记录写入失败：%s", exc)


def recent() -> list:
    path = os.path.join(util.home_dir(), FILENAME)
    if not os.path.exists(path):
        return []
    with closing(sqlite3.connect(path, timeout=0.5)) as db:
        db.row_factory = sqlite3.Row
        db.execute(SCHEMA)
        rows = db.execute("SELECT * FROM interceptions ORDER BY id DESC LIMIT ?", (LIMIT,))
        return [dict(row) for row in rows]
