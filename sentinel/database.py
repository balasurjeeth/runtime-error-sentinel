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
                    notification_status TEXT NOT NULL DEFAULT 'pending',
                    last_notification_attempt_at TEXT,
                    notifications_sent INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(incidents)")
            }
            if "last_notification_attempt_at" not in columns:
                connection.execute(
                    "ALTER TABLE incidents ADD COLUMN last_notification_attempt_at TEXT"
                )
            if "notifications_sent" not in columns:
                connection.execute(
                    "ALTER TABLE incidents ADD COLUMN notifications_sent INTEGER NOT NULL DEFAULT 0"
                )
            connection.execute(
                """
                UPDATE incidents
                SET last_notification_attempt_at = COALESCE(last_seen, first_seen)
                WHERE last_notification_attempt_at IS NULL
                  AND notification_status IN ('sent', 'failed')
                """
            )
            connection.execute(
                """
                UPDATE incidents SET notifications_sent = 1
                WHERE notification_status = 'sent' AND notifications_sent = 0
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
        alert_enabled: bool,
        alert_repeat_interval_seconds: int,
    ) -> tuple[dict[str, Any], bool, str | None, bool]:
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
                should_notify = False
                status = row["notification_status"]
                last_attempt = row["last_notification_attempt_at"]
                if alert_enabled and status != "sending":
                    if status in {"pending", "disabled"}:
                        should_notify = True
                    elif alert_repeat_interval_seconds and last_attempt:
                        due_at = now - timedelta(seconds=alert_repeat_interval_seconds)
                        should_notify = last_attempt <= timestamp(due_at)
                if should_notify:
                    connection.execute(
                        "UPDATE incidents SET notification_status = 'sending' WHERE id = ?",
                        (row["id"],),
                    )
                current = connection.execute(
                    "SELECT * FROM incidents WHERE id = ?", (row["id"],)
                ).fetchone()
                return dict(current), False, None, should_notify
            connection.execute(
                """
                INSERT INTO incidents (
                    id, fingerprint, kind, message, stack, url, environment, release,
                    proposal, first_seen, last_seen, approval_token_hash,
                    approval_expires_at, notification_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'sending')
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
            return dict(inserted), True, token, True

    def set_notification_status(self, incident_id: str, status: str) -> None:
        with self.connect() as connection:
            if status == "sent":
                connection.execute(
                    """
                    UPDATE incidents
                    SET notification_status = ?, last_notification_attempt_at = ?,
                        notifications_sent = notifications_sent + 1
                    WHERE id = ?
                    """,
                    (status, timestamp(utc_now()), incident_id),
                )
            else:
                connection.execute(
                    """
                    UPDATE incidents
                    SET notification_status = ?,
                        last_notification_attempt_at = CASE
                            WHEN ? = 'failed' THEN ?
                            ELSE last_notification_attempt_at
                        END
                    WHERE id = ?
                    """,
                    (status, status, timestamp(utc_now()), incident_id),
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
