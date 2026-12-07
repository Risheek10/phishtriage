"""P4: SQLite storage."""
from dataclasses import asdict, is_dataclass
import json
import sqlite3
from pathlib import Path

def init_db(path: str = "phishtriage.db"):
    conn = sqlite3.connect(path)
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            data TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


def save_result(path: str, verdict) -> None:
    conn = sqlite3.connect("phishtriage.db")
    cur = conn.cursor()

    cur.execute(
        "INSERT INTO results (data) VALUES (?)",
        (json.dumps(asdict(verdict) if is_dataclass(verdict) else verdict, default=str),)
    )

    conn.commit()
    conn.close()


def list_results() -> list:
    conn = sqlite3.connect("phishtriage.db")
    cur = conn.cursor()

    cur.execute("SELECT data FROM results")
    rows = cur.fetchall()

    conn.close()

    return [json.loads(row[0]) for row in rows]