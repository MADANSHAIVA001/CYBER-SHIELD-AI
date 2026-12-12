"""SQLite helpers for CyberShield AI.

Run directly (`python database/db.py`) to create the database and tables.
All queries are parameterised, which prevents SQL injection.
"""
import sqlite3
from contextlib import contextmanager
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "cybershield.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scam_type     TEXT NOT NULL,
    channel       TEXT NOT NULL,
    description   TEXT NOT NULL,
    incident_date TEXT,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_reports_type ON reports (scam_type);
"""


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    """Create tables if they do not exist."""
    with get_conn() as conn:
        conn.executescript(SCHEMA)


def add_report(scam_type, channel, description, incident_date=None):
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO reports (scam_type, channel, description, incident_date) "
            "VALUES (?, ?, ?, ?)",
            (scam_type, channel, description, incident_date),
        )
        return cur.lastrowid


def report_stats():
    """Aggregate counts only - individual reports are never shown publicly."""
    with get_conn() as conn:
        total = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        rows = conn.execute(
            "SELECT scam_type, COUNT(*) AS n FROM reports GROUP BY scam_type ORDER BY n DESC"
        ).fetchall()
    return {"total": total, "by_type": {r["scam_type"]: r["n"] for r in rows}}


if __name__ == "__main__":
    init_db()
    print(f"Database ready at {DB_PATH}")
