from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from sentinel.analysis import is_newer_release


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def timestamp(value: datetime) -> str:
    return value.isoformat(timespec="seconds")


class Database:
    NOTIFICATION_CLAIM_TIMEOUT_SECONDS = 120

    def __init__(self, path: str, now_fn: Callable[[], datetime] = utc_now):
        self.path = str(Path(path).expanduser())
        self.now_fn = now_fn

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    @staticmethod
    def _key_hash(key: str) -> str:
        return hashlib.sha256(key.encode("utf-8")).hexdigest()

    def initialize(
        self,
        *,
        default_user_id: str = "default",
        default_name: str = "Default owner",
        default_email: str | None = None,
        ingest_api_key: str | None = None,
        admin_api_key: str | None = None,
        alert_repeat_interval_seconds: int = 0,
        alert_backoff_multiplier: float = 1.0,
        slack_webhook_url: str | None = None,
        discord_webhook_url: str | None = None,
    ) -> None:
        with self.connect() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS app_users (
                    id TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    email TEXT,
                    ingest_key_hash TEXT NOT NULL UNIQUE,
                    admin_key_hash TEXT NOT NULL UNIQUE,
                    alert_repeat_interval_seconds INTEGER NOT NULL DEFAULT 0,
                    alert_backoff_multiplier REAL NOT NULL DEFAULT 1.0,
                    slack_webhook_url TEXT,
                    discord_webhook_url TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )
            user_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(app_users)")
            }
            if "alert_backoff_multiplier" not in user_columns:
                connection.execute(
                    "ALTER TABLE app_users ADD COLUMN alert_backoff_multiplier REAL NOT NULL DEFAULT 1.0"
                )
            if "slack_webhook_url" not in user_columns:
                connection.execute("ALTER TABLE app_users ADD COLUMN slack_webhook_url TEXT")
            if "discord_webhook_url" not in user_columns:
                connection.execute("ALTER TABLE app_users ADD COLUMN discord_webhook_url TEXT")
            # Keep bootstrap credentials as hashes; only newly provisioned keys are returned once.
            connection.execute(
                """
                INSERT INTO app_users (
                    id, display_name, email, ingest_key_hash, admin_key_hash,
                    alert_repeat_interval_seconds, alert_backoff_multiplier,
                    slack_webhook_url, discord_webhook_url, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    display_name = excluded.display_name,
                    email = excluded.email,
                    ingest_key_hash = excluded.ingest_key_hash,
                    admin_key_hash = excluded.admin_key_hash,
                    alert_repeat_interval_seconds = excluded.alert_repeat_interval_seconds,
                    alert_backoff_multiplier = excluded.alert_backoff_multiplier,
                    slack_webhook_url = excluded.slack_webhook_url,
                    discord_webhook_url = excluded.discord_webhook_url
                """,
                (
                    default_user_id,
                    default_name,
                    default_email,
                    self._key_hash(ingest_api_key or secrets.token_urlsafe(32)),
                    self._key_hash(admin_api_key or secrets.token_urlsafe(32)),
                    alert_repeat_interval_seconds,
                    alert_backoff_multiplier,
                    slack_webhook_url,
                    discord_webhook_url,
                    timestamp(self.now_fn()),
                ),
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL UNIQUE,
                    user_id TEXT NOT NULL DEFAULT 'default',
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
                    notifications_sent INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'open',
                    backoff_count INTEGER NOT NULL DEFAULT 0,
                    occurrences_since_last_alert INTEGER NOT NULL DEFAULT 0,
                    last_alert_occurrences INTEGER NOT NULL DEFAULT 0,
                    is_regression INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(incidents)")
            }
            initialize_alert_occurrences = "occurrences_since_last_alert" not in columns
            initialize_backoff_count = "backoff_count" not in columns
            if "user_id" not in columns:
                connection.execute("ALTER TABLE incidents ADD COLUMN user_id TEXT")
            connection.execute(
                "UPDATE incidents SET user_id = ? WHERE user_id IS NULL",
                (default_user_id,),
            )
            # 2026-11-11: Preserve old incidents while making matching tenant-local.
            rows = connection.execute(
                "SELECT id, fingerprint FROM incidents WHERE fingerprint NOT LIKE 'tenant:%'"
            ).fetchall()
            for row in rows:
                connection.execute(
                    "UPDATE incidents SET fingerprint = ? WHERE id = ?",
                    (f"tenant:{default_user_id}:{row['fingerprint']}", row["id"]),
                )
            if "last_notification_attempt_at" not in columns:
                connection.execute(
                    "ALTER TABLE incidents ADD COLUMN last_notification_attempt_at TEXT"
                )
            if "notifications_sent" not in columns:
                connection.execute(
                    "ALTER TABLE incidents ADD COLUMN notifications_sent INTEGER NOT NULL DEFAULT 0"
                )
            for name, declaration in (
                ("status", "TEXT NOT NULL DEFAULT 'open'"),
                ("backoff_count", "INTEGER NOT NULL DEFAULT 0"),
                ("occurrences_since_last_alert", "INTEGER NOT NULL DEFAULT 0"),
                ("last_alert_occurrences", "INTEGER NOT NULL DEFAULT 0"),
                ("is_regression", "INTEGER NOT NULL DEFAULT 0"),
            ):
                if name not in columns:
                    connection.execute(f"ALTER TABLE incidents ADD COLUMN {name} {declaration}")
                    columns.add(name)
            connection.execute("UPDATE incidents SET status = 'ignored' WHERE status = 'muted'")
            if initialize_alert_occurrences:
                # Initialize only on schema upgrade; zero is meaningful after a successful digest.
                connection.execute(
                    """
                    UPDATE incidents
                    SET occurrences_since_last_alert = occurrences
                    WHERE occurrences_since_last_alert = 0 AND occurrences > 0
                    """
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
            if initialize_backoff_count:
                connection.execute(
                    """
                    UPDATE incidents
                    SET backoff_count = notifications_sent
                    WHERE notifications_sent > 0
                    """
                )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS incidents_last_seen ON incidents(last_seen DESC)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS incidents_user_last_seen ON incidents(user_id, last_seen DESC)"
            )

    def create_user(
        self,
        *,
        display_name: str,
        email: str | None,
        alert_repeat_interval_seconds: int,
        alert_backoff_multiplier: float,
        slack_webhook_url: str | None,
        discord_webhook_url: str | None,
    ) -> dict[str, Any]:
        user_id = secrets.token_urlsafe(18)
        ingest_key = secrets.token_urlsafe(32)
        admin_key = secrets.token_urlsafe(32)
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO app_users (
                    id, display_name, email, ingest_key_hash, admin_key_hash,
                    alert_repeat_interval_seconds, alert_backoff_multiplier,
                    slack_webhook_url, discord_webhook_url, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    display_name,
                    email,
                    self._key_hash(ingest_key),
                    self._key_hash(admin_key),
                    alert_repeat_interval_seconds,
                    alert_backoff_multiplier,
                    slack_webhook_url,
                    discord_webhook_url,
                    timestamp(self.now_fn()),
                ),
            )
        return {
            "id": user_id,
            "display_name": display_name,
            "email": email,
            "ingest_api_key": ingest_key,
            "admin_api_key": admin_key,
            "alert_repeat_interval_seconds": alert_repeat_interval_seconds,
            "alert_backoff_multiplier": alert_backoff_multiplier,
        }

    def get_user_by_key(self, key: str, key_kind: str) -> dict[str, Any] | None:
        if key_kind not in {"ingest", "admin"}:
            raise ValueError("Unsupported API key type")
        column = "ingest_key_hash" if key_kind == "ingest" else "admin_key_hash"
        with self.connect() as connection:
            row = connection.execute(
                f"SELECT id, display_name, email, alert_repeat_interval_seconds, "
                f"alert_backoff_multiplier, slack_webhook_url, discord_webhook_url "
                f"FROM app_users WHERE {column} = ?",
                (self._key_hash(key),),
            ).fetchone()
            return dict(row) if row else None

    def list_users(self) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                """
                SELECT id, display_name, email, alert_repeat_interval_seconds,
                       alert_backoff_multiplier, created_at,
                       CASE WHEN slack_webhook_url IS NULL THEN 0 ELSE 1 END AS slack_webhook_configured,
                       CASE WHEN discord_webhook_url IS NULL THEN 0 ELSE 1 END AS discord_webhook_configured
                FROM app_users ORDER BY created_at
                """
            ).fetchall()
            users = [dict(row) for row in rows]
            for user in users:
                user["slack_webhook_configured"] = bool(user["slack_webhook_configured"])
                user["discord_webhook_configured"] = bool(user["discord_webhook_configured"])
            return users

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
        user_id: str,
        alert_enabled: bool,
        alert_repeat_interval_seconds: int,
        alert_backoff_multiplier: float,
    ) -> tuple[dict[str, Any], bool, str | None, bool]:
        now = self.now_fn()
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        expires = timestamp(now + timedelta(days=7))
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM incidents WHERE fingerprint = ? AND user_id = ?",
                (incident_fingerprint, user_id),
            ).fetchone()
            if row:
                regression = (
                    row["status"] == "resolved"
                    and is_newer_release(row["release"], release)
                )
                latest_release = row["release"]
                if regression or (
                    row["status"] != "resolved"
                    and (not latest_release or is_newer_release(latest_release, release))
                ):
                    latest_release = release
                if regression:
                    connection.execute(
                        """
                        UPDATE incidents
                        SET status = 'regressed', release = ?, backoff_count = 0,
                            occurrences_since_last_alert = 0, is_regression = 1,
                            notification_status = 'pending'
                        WHERE id = ?
                        """,
                        (release, row["id"]),
                    )
                connection.execute(
                    """
                    UPDATE incidents
                    SET last_seen = ?, occurrences = occurrences + 1,
                        occurrences_since_last_alert = occurrences_since_last_alert + 1,
                        release = ?
                    WHERE id = ?
                    """,
                    (timestamp(now), latest_release, row["id"]),
                )
                should_notify = False
                status = "pending" if regression else row["notification_status"]
                last_attempt = row["last_notification_attempt_at"]
                claim_expired = (
                    status == "sending"
                    and last_attempt is not None
                    and last_attempt
                    <= timestamp(now - timedelta(seconds=self.NOTIFICATION_CLAIM_TIMEOUT_SECONDS))
                )
                if alert_enabled and row["status"] not in {"acknowledged", "ignored"}:
                    if regression:
                        should_notify = True
                    elif claim_expired:
                        should_notify = True
                    elif status == "sending":
                        should_notify = False
                    elif status in {"pending", "disabled"}:
                        should_notify = True
                    elif alert_repeat_interval_seconds and last_attempt:
                        effective_interval = min(
                            alert_repeat_interval_seconds
                            * (alert_backoff_multiplier ** min(row["backoff_count"], 10)),
                            31_536_000,
                        )
                        due_at = now - timedelta(seconds=effective_interval)
                        should_notify = last_attempt <= timestamp(due_at)
                if should_notify:
                    # Claim the send inside this transaction to prevent duplicate reminders.
                    connection.execute(
                        """
                        UPDATE incidents
                        SET notification_status = 'sending', last_notification_attempt_at = ?
                        WHERE id = ?
                        """,
                        (timestamp(now), row["id"]),
                    )
                current = connection.execute(
                    "SELECT * FROM incidents WHERE id = ?", (row["id"],)
                ).fetchone()
                incident = dict(current)
                incident["alert_occurrences"] = current["occurrences_since_last_alert"]
                incident["alert_total_occurrences"] = current["occurrences"]
                incident["regression_alert"] = bool(current["is_regression"])
                return incident, False, None, should_notify
            connection.execute(
                """
                INSERT INTO incidents (
                    id, fingerprint, kind, message, stack, url, environment, release,
                    user_id, proposal, first_seen, last_seen, approval_token_hash,
                    approval_expires_at, notification_status, occurrences_since_last_alert,
                    last_notification_attempt_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'sending', 1, ?)
                """,
                (
                    incident_id, incident_fingerprint, kind, message, stack, url,
                    environment, release, user_id, proposal, timestamp(now), timestamp(now),
                    token_hash, expires, timestamp(now),
                ),
            )
            inserted = connection.execute(
                "SELECT * FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
            incident = dict(inserted)
            incident["alert_occurrences"] = 1
            incident["alert_total_occurrences"] = 1
            incident["regression_alert"] = False
            return incident, True, token, True

    def set_notification_status(
        self,
        incident_id: str,
        status: str,
        alert_occurrences: int = 0,
    ) -> None:
        with self.connect() as connection:
            if status in {"sent", "partial"}:
                connection.execute(
                    """
                    UPDATE incidents
                    SET notification_status = ?, last_notification_attempt_at = ?,
                        notifications_sent = notifications_sent + 1,
                        backoff_count = backoff_count + 1,
                        occurrences_since_last_alert = MAX(
                            0, occurrences_since_last_alert - ?
                        ),
                        last_alert_occurrences = ?,
                        is_regression = 0
                    WHERE id = ?
                    """,
                    (
                        status, timestamp(self.now_fn()), alert_occurrences,
                        alert_occurrences, incident_id,
                    ),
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
                    (status, status, timestamp(self.now_fn()), incident_id),
                )

    def update_status(self, incident_id: str, user_id: str, status: str) -> bool:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                UPDATE incidents
                SET status = ?,
                    notification_status = CASE
                        WHEN ? = 'open' AND status IN (
                            'acknowledged', 'ignored', 'muted', 'resolved', 'regressed'
                        ) THEN 'pending'
                        ELSE notification_status
                    END
                WHERE id = ? AND user_id = ?
                """,
                (status, status, incident_id, user_id),
            )
            return cursor.rowcount > 0

    def get(self, incident_id: str, user_id: str | None = None) -> dict[str, Any] | None:
        with self.connect() as connection:
            if user_id is None:
                row = connection.execute(
                    "SELECT * FROM incidents WHERE id = ?", (incident_id,)
                ).fetchone()
            else:
                row = connection.execute(
                    "SELECT * FROM incidents WHERE id = ? AND user_id = ?",
                    (incident_id, user_id),
                ).fetchone()
            return dict(row) if row else None

    def list(self, user_id: str, limit: int) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM incidents WHERE user_id = ? ORDER BY last_seen DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
            return [dict(row) for row in rows]

    def check_token(self, incident_id: str, token: str) -> str:
        # Approval-link tokens authorize read-only details; decisions require the owner's admin key.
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
        if row["approval_expires_at"] < timestamp(self.now_fn()):
            return "expired"
        return "ok"

    def decide_as_admin(self, incident_id: str, user_id: str, decision: str) -> str:
        with self.connect() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET approval_status = ?, approval_token_hash = '' "
                "WHERE id = ? AND user_id = ? AND approval_status = 'pending'",
                (f"{decision}d", incident_id, user_id),
            )
            if cursor.rowcount:
                return "ok"
            return "not_found_or_decided"
