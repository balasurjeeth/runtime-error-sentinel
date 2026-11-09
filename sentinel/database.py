from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def timestamp(value: datetime) -> str:
    return value.isoformat(timespec="seconds")


class Database:
    def __init__(self, path: str):
        self.path = str(Path(path).expanduser())

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def initialize(self) -> None:
        with self.connect() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL UNIQUE,
                    kind TEXT NOT NULL,
                    message TEXT NOT NULL,
                    stack TEXT,
                    url TEXT,
                    environment TEXT,
                    release TEXT,
                    proposal TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    occurrences INTEGER NOT NULL DEFAULT 1,
                    approval_status TEXT NOT NULL DEFAULT 'pending',
                    approval_token_hash TEXT NOT NULL,
                    approval_expires_at TEXT NOT NULL,
                    notification_status TEXT NOT NULL DEFAULT 'pending'
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS incidents_last_seen ON incidents(last_seen DESC)"
            )

    def record(
        self,
        *,
        incident_id: str,
        incident_fingerprint: str,
        kind: str,
        message: str,
        stack: str | None,
        url: str | None,
        environment: str | None,
        release: str | None,
        proposal: str,
    ) -> tuple[dict[str, Any], bool, str | None]:
        now = utc_now()
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        expires = timestamp(now + timedelta(days=7))
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM incidents WHERE fingerprint = ?", (incident_fingerprint,)
            ).fetchone()
            if row:
                connection.execute(
                    "UPDATE incidents SET last_seen = ?, occurrences = occurrences + 1 WHERE id = ?",
                    (timestamp(now), row["id"]),
                )
                current = connection.execute(
                    "SELECT * FROM incidents WHERE id = ?", (row["id"],)
                ).fetchone()
                return dict(current), False, None
            connection.execute(
                """
                INSERT INTO incidents (
                    id, fingerprint, kind, message, stack, url, environment, release,
                    proposal, first_seen, last_seen, approval_token_hash,
                    approval_expires_at, notification_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')
                """,
                (
                    incident_id, incident_fingerprint, kind, message, stack, url,
                    environment, release, proposal, timestamp(now), timestamp(now),
                    token_hash, expires,
                ),
            )
            inserted = connection.execute(
                "SELECT * FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
            return dict(inserted), True, token

    def set_notification_status(self, incident_id: str, status: str) -> None:
        with self.connect() as connection:
            connection.execute(
                "UPDATE incidents SET notification_status = ? WHERE id = ?",
                (status, incident_id),
            )

    def get(self, incident_id: str) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
            return dict(row) if row else None

    def list(self, limit: int) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM incidents ORDER BY last_seen DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(row) for row in rows]

    def decide_with_token(self, incident_id: str, token: str, decision: str) -> str:
        result = self.check_token(incident_id, token)
        if result != "ok":
            return result
        digest = hashlib.sha256(token.encode()).hexdigest()
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT approval_token_hash, approval_expires_at, approval_status FROM incidents WHERE id = ?",
                (incident_id,),
            ).fetchone()
            if not row or not hmac.compare_digest(row["approval_token_hash"], digest):
                return "invalid"
            if row["approval_expires_at"] < timestamp(utc_now()):
                return "expired"
            if row["approval_status"] != "pending":
                return "already_decided"
            connection.execute(
                "UPDATE incidents SET approval_status = ?, approval_token_hash = '' WHERE id = ?",
                (f"{decision}d", incident_id),
            )
            return "ok"

    def check_token(self, incident_id: str, token: str) -> str:
        digest = hashlib.sha256(token.encode()).hexdigest()
        with self.connect() as connection:
            row = connection.execute(
                "SELECT approval_token_hash, approval_expires_at, approval_status FROM incidents WHERE id = ?",
                (incident_id,),
            ).fetchone()
        if not row:
            return "invalid"
        if row["approval_status"] != "pending":
            return "already_decided"
        if not hmac.compare_digest(row["approval_token_hash"], digest):
            return "invalid"
        if row["approval_expires_at"] < timestamp(utc_now()):
            return "expired"
        return "ok"

    def decide_as_admin(self, incident_id: str, decision: str) -> str:
        with self.connect() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET approval_status = ?, approval_token_hash = '' "
                "WHERE id = ? AND approval_status = 'pending'",
                (f"{decision}d", incident_id),
            )
            if cursor.rowcount:
                return "ok"
            return "not_found_or_decided"
