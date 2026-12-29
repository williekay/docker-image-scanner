"""SQLite repository for scan history.

Storing scans turns a one-shot linter into something that can answer
"is this image getting better or worse?" and gate on regressions.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .errors import NotFoundError, StorageError, ValidationError
from .scanner import ScanReport

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    source TEXT NOT NULL,
    image TEXT NOT NULL DEFAULT '',
    score INTEGER NOT NULL,
    grade TEXT NOT NULL,
    finding_count INTEGER NOT NULL,
    layer_count INTEGER NOT NULL,
    total_bytes INTEGER NOT NULL,
    findings TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_source ON scans(source, created_at);
"""


class ScanRepository:
    def __init__(self, database_path: str | Path = ":memory:"):
        self.database_path = str(database_path)
        self._lock = threading.Lock()
        self._memory_conn = None
        if self.database_path == ":memory:":
            self._memory_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._memory_conn.row_factory = sqlite3.Row
            self._memory_conn.execute("PRAGMA foreign_keys = ON")
        try:
            with self._connect() as conn:
                conn.executescript(_SCHEMA)
        except sqlite3.Error as exc:
            raise StorageError(f"cannot open database {database_path}: {exc}") from exc

    @contextmanager
    def _connect(self):
        if self._memory_conn is not None:
            with self._lock:
                try:
                    yield self._memory_conn
                    self._memory_conn.commit()
                except sqlite3.Error as exc:
                    self._memory_conn.rollback()
                    raise StorageError(str(exc)) from exc
            return
        conn = sqlite3.connect(self.database_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except sqlite3.Error as exc:
            conn.rollback()
            raise StorageError(str(exc)) from exc
        finally:
            conn.close()

    def save_scan(self, report: ScanReport, *, source: str) -> int:
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO scans (created_at, source, image, score, grade,"
                " finding_count, layer_count, total_bytes, findings)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (datetime.now(timezone.utc).isoformat(), source, report.image,
                 report.score, report.grade, len(report.findings),
                 report.layer_count, report.total_bytes,
                 json.dumps([asdict(f) for f in report.findings])))
            return int(cursor.lastrowid)

    @staticmethod
    def _row(row) -> dict:
        item = dict(row)
        item["findings"] = json.loads(item["findings"])
        return item

    def list_scans(self, *, page: int = 1, page_size: int = 20,
                   source: str | None = None,
                   min_score: int | None = None) -> dict:
        if page < 1:
            raise ValidationError("page must be >= 1")
        if not 1 <= page_size <= 200:
            raise ValidationError("page_size must be between 1 and 200")
        clauses, params = [], []
        if source:
            clauses.append("source = ?")
            params.append(source)
        if min_score is not None:
            clauses.append("score >= ?")
            params.append(min_score)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM scans {where}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM scans {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*params, page_size, (page - 1) * page_size]).fetchall()
        return {"items": [self._row(r) for r in rows], "total": total,
                "page": page, "page_size": page_size}

    def get_scan(self, scan_id: int) -> dict:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?",
                               (scan_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"scan {scan_id} not found")
        return self._row(row)

    def latest_for_source(self, source: str) -> dict | None:
        page = self.list_scans(page=1, page_size=1, source=source)
        return page["items"][0] if page["items"] else None

    def metrics(self) -> dict:
        with self._connect() as conn:
            scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            avg = conn.execute("SELECT AVG(score) FROM scans").fetchone()[0]
            by_grade = dict(conn.execute(
                "SELECT grade, COUNT(*) FROM scans GROUP BY grade"))
            findings = conn.execute(
                "SELECT COALESCE(SUM(finding_count), 0) FROM scans").fetchone()[0]
        return {"scans": scans, "average_score": round(avg, 2) if avg else None,
                "scans_by_grade": by_grade, "total_findings": findings}
