"""SQLite persistence for SecPulse scan history (parameterized queries only)."""

from __future__ import annotations

from contextlib import closing
import json
import os
import sqlite3
from typing import Any

DB_PATH = os.environ.get(
    "SECPULSE_DB_PATH",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "secpulse.db"),
)


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with closing(_connect()) as conn, conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                domain TEXT NOT NULL,
                score INTEGER NOT NULL,
                grade TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                report_json TEXT NOT NULL
            )
            """
        )


def save_scan(report: dict[str, Any]) -> int:
    with closing(_connect()) as conn, conn:
        cur = conn.execute(
            """
            INSERT INTO scans (url, domain, score, grade, scanned_at, report_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                report["url"],
                report["domain"],
                int(report["score"]),
                report["grade"],
                report["scanned_at"],
                json.dumps(report),
            ),
        )
        return int(cur.lastrowid)


def list_scans(limit: int = 20) -> list[dict[str, Any]]:
    with closing(_connect()) as conn:
        rows = conn.execute(
            """
            SELECT id, url, domain, score, grade, scanned_at
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def get_scan(scan_id: int) -> dict[str, Any] | None:
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT id, report_json FROM scans WHERE id = ?",
            (scan_id,),
        ).fetchone()
        if not row:
            return None
        data = json.loads(row["report_json"])
        data["id"] = row["id"]
        return data
