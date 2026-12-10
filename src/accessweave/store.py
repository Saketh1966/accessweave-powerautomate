"""SQLite WAL Mock Microsoft Graph Directory, JML event receipts & SHA-256 audit chain."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from accessweave.models import Department, DirectoryUser, EmploymentStatus, utc_now_iso


class AccessWeaveStore:
    """Persistent Mock Microsoft Graph & Governance Audit store."""

    def __init__(self, db_path: str = "data/accessweave.db") -> None:
        self.db_path = db_path
        self._mem_conn: sqlite3.Connection | None = None
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        if self.db_path == ":memory:":
            if self._mem_conn is None:
                self._mem_conn = sqlite3.connect(":memory:", check_same_thread=False)
                self._mem_conn.row_factory = sqlite3.Row
            return self._mem_conn
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _close(self, conn: sqlite3.Connection) -> None:
        if self.db_path != ":memory:":
            conn.close()

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS directory_users (
                    employee_id TEXT PRIMARY KEY,
                    upn TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    department TEXT NOT NULL,
                    job_title TEXT NOT NULL,
                    employment_status TEXT NOT NULL,
                    account_enabled INTEGER NOT NULL,
                    active_sessions INTEGER NOT NULL,
                    assigned_groups_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS jml_receipts (
                    event_id TEXT PRIMARY KEY,
                    employee_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    employee_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.commit()
        finally:
            self._close(conn)

    def reset(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(
                """
                DELETE FROM directory_users;
                DELETE FROM jml_receipts;
                DELETE FROM audit_events;
                """
            )
            conn.commit()
        finally:
            self._close(conn)

    def upsert_user(self, user: DirectoryUser) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO directory_users (
                    employee_id, upn, display_name, department, job_title,
                    employment_status, account_enabled, active_sessions,
                    assigned_groups_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(employee_id) DO UPDATE SET
                    department=excluded.department,
                    job_title=excluded.job_title,
                    employment_status=excluded.employment_status,
                    account_enabled=excluded.account_enabled,
                    active_sessions=excluded.active_sessions,
                    assigned_groups_json=excluded.assigned_groups_json,
                    updated_at=excluded.updated_at
                """,
                (
                    user.employee_id,
                    user.upn,
                    user.display_name,
                    user.department.value,
                    user.job_title,
                    user.employment_status.value,
                    int(user.account_enabled),
                    user.active_sessions,
                    json.dumps(sorted(set(user.assigned_groups))),
                    user.updated_at,
                ),
            )
            conn.commit()
        finally:
            self._close(conn)

    def get_user(self, employee_id: str) -> DirectoryUser | None:
        conn = self._connect()
        try:
            r = conn.execute(
                "SELECT * FROM directory_users WHERE employee_id = ?", (employee_id,)
            ).fetchone()
            if r is None:
                return None
            return DirectoryUser(
                employee_id=r["employee_id"],
                upn=r["upn"],
                display_name=r["display_name"],
                department=Department(r["department"]),
                job_title=r["job_title"],
                employment_status=EmploymentStatus(r["employment_status"]),
                account_enabled=bool(r["account_enabled"]),
                active_sessions=r["active_sessions"],
                assigned_groups=json.loads(r["assigned_groups_json"]),
                updated_at=r["updated_at"],
            )
        finally:
            self._close(conn)

    def list_users(self) -> list[DirectoryUser]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM directory_users ORDER BY employee_id").fetchall()
            return [
                DirectoryUser(
                    employee_id=r["employee_id"],
                    upn=r["upn"],
                    display_name=r["display_name"],
                    department=Department(r["department"]),
                    job_title=r["job_title"],
                    employment_status=EmploymentStatus(r["employment_status"]),
                    account_enabled=bool(r["account_enabled"]),
                    active_sessions=r["active_sessions"],
                    assigned_groups=json.loads(r["assigned_groups_json"]),
                    updated_at=r["updated_at"],
                )
                for r in rows
            ]
        finally:
            self._close(conn)

    def get_jml_receipt(self, event_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            r = conn.execute(
                "SELECT * FROM jml_receipts WHERE event_id = ?", (event_id,)
            ).fetchone()
            return json.loads(r["result_json"]) if r else None
        finally:
            self._close(conn)

    def save_jml_receipt(
        self, event_id: str, employee_id: str, event_type: str, status: str, payload: dict[str, Any]
    ) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO jml_receipts (
                    event_id, employee_id, event_type, status, result_json, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(event_id) DO UPDATE SET
                    status=excluded.status,
                    result_json=excluded.result_json
                """,
                (event_id, employee_id, event_type, status, json.dumps(payload), utc_now_iso()),
            )
            conn.commit()
        finally:
            self._close(conn)

    def append_audit_event(
        self, employee_id: str, event_type: str, actor: str, payload: dict[str, Any]
    ) -> str:
        conn = self._connect()
        try:
            last = conn.execute(
                "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = last["event_hash"] if last else "GENESIS_0000000000"
            created_at = utc_now_iso()
            payload_json = json.dumps(payload, sort_keys=True)
            raw = f"{prev_hash}|{employee_id}|{event_type}|{actor}|{payload_json}|{created_at}"
            event_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            conn.execute(
                """
                INSERT INTO audit_events (
                    employee_id, event_type, actor, payload_json, prev_hash, event_hash, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (employee_id, event_type, actor, payload_json, prev_hash, event_hash, created_at),
            )
            conn.commit()
            return event_hash
        finally:
            self._close(conn)

    def verify_audit_chain(self) -> bool:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()
            expected_prev = "GENESIS_0000000000"
            for r in rows:
                if r["prev_hash"] != expected_prev:
                    return False
                raw = (
                    f"{r['prev_hash']}|{r['employee_id']}|{r['event_type']}|"
                    f"{r['actor']}|{r['payload_json']}|{r['created_at']}"
                )
                if hashlib.sha256(raw.encode("utf-8")).hexdigest() != r["event_hash"]:
                    return False
                expected_prev = r["event_hash"]
            return True
        finally:
            self._close(conn)

    def list_audit_events(self, limit: int = 100) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            self._close(conn)
