"""SQLite storage for investigation history. One table, JSON text columns."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime

from config import settings
from modules.detection_engine import Alert
from modules.investigation_manager import InvestigationResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS investigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    logs_analyzed INTEGER NOT NULL,
    detected_events TEXT NOT NULL,
    agent_findings TEXT NOT NULL,
    risk_assessment TEXT NOT NULL,
    recommendations TEXT NOT NULL
)
"""


class DatabaseError(RuntimeError):
    """Raised when the history database cannot be used. The message is safe to show."""


def _connect(path=None) -> sqlite3.Connection:
    path = path or settings.DATABASE_PATH
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(path)
        conn.row_factory = sqlite3.Row
        conn.execute(SCHEMA)
        return conn
    except (sqlite3.Error, OSError) as exc:
        raise DatabaseError(f"Cannot open the history database: {exc}") from exc


def save_investigation(logs_analyzed: int, alerts: list[Alert], result: InvestigationResult, path=None) -> int:
    """Store one finished investigation and return its id."""
    data = result.to_dict()
    row = (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        logs_analyzed,
        json.dumps([a.to_dict() for a in alerts]),
        json.dumps(data["threat"]),
        json.dumps(data["risk"]),
        json.dumps(data["advice"]),
    )
    try:
        with closing(_connect(path)) as conn, conn:
            cur = conn.execute(
                "INSERT INTO investigations (created_at, logs_analyzed, detected_events, agent_findings, "
                "risk_assessment, recommendations) VALUES (?, ?, ?, ?, ?, ?)",
                row,
            )
            return cur.lastrowid
    except sqlite3.Error as exc:
        raise DatabaseError(f"Could not save the investigation: {exc}") from exc


def _to_dict(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "created_at": row["created_at"],
        "logs_analyzed": row["logs_analyzed"],
        "alerts": json.loads(row["detected_events"]),
        "threat": json.loads(row["agent_findings"]),
        "risk": json.loads(row["risk_assessment"]),
        "advice": json.loads(row["recommendations"]),
    }


def list_investigations(path=None) -> list[dict]:
    """All stored investigations, newest first."""
    try:
        with closing(_connect(path)) as conn:
            rows = conn.execute("SELECT * FROM investigations ORDER BY id DESC").fetchall()
        return [_to_dict(r) for r in rows]
    except (sqlite3.Error, json.JSONDecodeError) as exc:
        raise DatabaseError(f"Could not read the history: {exc}") from exc


def get_investigation(investigation_id: int, path=None) -> dict | None:
    return next((i for i in list_investigations(path) if i["id"] == investigation_id), None)
