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
    MAX_ALERT_INTERVAL_SECONDS = 86_400

    def __init__(self, path: str, now_fn: Callable[[], datetime] = utc_now):
        self.path = str(Path(path).expanduser())
        self.now_fn = now_fn

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=5000")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=NORMAL")
        return connection

    @staticmethod
    def _key_hash(key: str) -> str:
        return hashlib.sha256(key.encode("utf-8")).hexdigest()

    @classmethod
    def _reminder_interval(
        cls,
        incident_fingerprint: str,
        alert_count: int,
        base_interval: int,
        multiplier: float,
    ) -> float:
        raw_interval = min(
            base_interval * (multiplier ** min(alert_count, 10)),
            cls.MAX_ALERT_INTERVAL_SECONDS,
        )
        jitter_hash = hashlib.sha256(
            f"{incident_fingerprint}:{alert_count}".encode("utf-8")
        ).digest()
        jitter = 0.9 + (int.from_bytes(jitter_hash[:8], "big") / (2**64 - 1)) * 0.2
        return min(raw_interval * jitter, cls.MAX_ALERT_INTERVAL_SECONDS)

    def initialize(
        self,
        *,
        default_user_id: str = "default",
        default_name: str = "Default owner",
        default_email: str | None = None,
        ingest_api_key: str | None = None,
        admin_api_key: str | None = None,
        alert_repeat_interval_seconds: int = 0,
        alert_backoff_multiplier: float = 2.0,
        slack_webhook_url: str | None = None,
        discord_webhook_url: str | None = None,
        telegram_bot_token: str | None = None,
        telegram_chat_id: str | None = None,
        generic_webhook_url: str | None = None,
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
                    alert_backoff_multiplier REAL NOT NULL DEFAULT 2.0,
                    slack_webhook_url TEXT,
                    discord_webhook_url TEXT,
                    telegram_bot_token TEXT,
                    telegram_chat_id TEXT,
                    generic_webhook_url TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )
            user_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(app_users)")
            }
            if "alert_backoff_multiplier" not in user_columns:
                connection.execute(
                    "ALTER TABLE app_users ADD COLUMN alert_backoff_multiplier REAL NOT NULL DEFAULT 2.0"
                )
            if "slack_webhook_url" not in user_columns:
                connection.execute("ALTER TABLE app_users ADD COLUMN slack_webhook_url TEXT")
            if "discord_webhook_url" not in user_columns:
                connection.execute("ALTER TABLE app_users ADD COLUMN discord_webhook_url TEXT")
            for name in ("telegram_bot_token", "telegram_chat_id", "generic_webhook_url"):
                if name not in user_columns:
                    connection.execute(f"ALTER TABLE app_users ADD COLUMN {name} TEXT")
            # Keep bootstrap credentials as hashes; only newly provisioned keys are returned once.
            connection.execute(
                """
                INSERT INTO app_users (
                    id, display_name, email, ingest_key_hash, admin_key_hash,
                    alert_repeat_interval_seconds, alert_backoff_multiplier,
                    slack_webhook_url, discord_webhook_url, telegram_bot_token,
                    telegram_chat_id, generic_webhook_url, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    display_name = excluded.display_name,
                    email = excluded.email,
                    ingest_key_hash = excluded.ingest_key_hash,
                    admin_key_hash = excluded.admin_key_hash,
                    alert_repeat_interval_seconds = excluded.alert_repeat_interval_seconds,
                    alert_backoff_multiplier = excluded.alert_backoff_multiplier,
                    slack_webhook_url = excluded.slack_webhook_url,
                    discord_webhook_url = excluded.discord_webhook_url,
                    telegram_bot_token = excluded.telegram_bot_token,
                    telegram_chat_id = excluded.telegram_chat_id,
                    generic_webhook_url = excluded.generic_webhook_url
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
                    telegram_bot_token,
                    telegram_chat_id,
                    generic_webhook_url,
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
                    first_seen_release TEXT,
                    last_seen_release TEXT,
                    request_metadata TEXT NOT NULL DEFAULT '{}',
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
                    is_regression INTEGER NOT NULL DEFAULT 0,
                    alert_count INTEGER NOT NULL DEFAULT 0,
                    last_velocity_alert_at TEXT,
                    breadcrumbs TEXT NOT NULL DEFAULT '[]',
                    root_cause_hint TEXT,
                    suggested_fix TEXT
                )
                """
            )
            columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(incidents)")
            }
            initialize_alert_occurrences = "occurrences_since_last_alert" not in columns
            initialize_backoff_count = "backoff_count" not in columns
            initialize_alert_count = "alert_count" not in columns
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
                ("first_seen_release", "TEXT"),
                ("last_seen_release", "TEXT"),
                ("request_metadata", "TEXT NOT NULL DEFAULT '{}'"),
                ("backoff_count", "INTEGER NOT NULL DEFAULT 0"),
                ("occurrences_since_last_alert", "INTEGER NOT NULL DEFAULT 0"),
                ("last_alert_occurrences", "INTEGER NOT NULL DEFAULT 0"),
                ("is_regression", "INTEGER NOT NULL DEFAULT 0"),
                ("alert_count", "INTEGER NOT NULL DEFAULT 0"),
                ("last_velocity_alert_at", "TEXT"),
                ("breadcrumbs", "TEXT NOT NULL DEFAULT '[]'"),
                ("root_cause_hint", "TEXT"),
                ("suggested_fix", "TEXT"),
            ):
                if name not in columns:
                    connection.execute(f"ALTER TABLE incidents ADD COLUMN {name} {declaration}")
                    columns.add(name)
            connection.execute(
                """
                UPDATE incidents
                SET first_seen_release = COALESCE(first_seen_release, release),
                    last_seen_release = COALESCE(last_seen_release, release)
                WHERE first_seen_release IS NULL OR last_seen_release IS NULL
                """
            )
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
            if initialize_alert_count:
                connection.execute(
                    """
                    UPDATE incidents
                    SET alert_count = MAX(0, notifications_sent - 1)
                    """
                )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS incident_occurrences (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    occurred_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS source_maps (
                    user_id TEXT NOT NULL,
                    release TEXT NOT NULL,
                    generated_file TEXT NOT NULL,
                    content TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (user_id, release, generated_file)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS incident_occurrences_window
                ON incident_occurrences(incident_id, occurred_at)
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS alert_deliveries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    attempt INTEGER NOT NULL,
                    http_status INTEGER,
                    delivered INTEGER NOT NULL,
                    error TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS alert_deliveries_incident
                ON alert_deliveries(user_id, incident_id, created_at DESC)
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS incidents_last_seen ON incidents(last_seen DESC)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS incidents_user_last_seen ON incidents(user_id, last_seen DESC)"
            )

    def prune(self, retention_days: int) -> dict[str, int]:
        if not 1 <= retention_days <= 3650:
            raise ValueError("retention_days must be between 1 and 3650")
        cutoff = timestamp(self.now_fn() - timedelta(days=retention_days))
        connection = self.connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            expired_incident_filter = (
                "SELECT id FROM incidents WHERE status = 'resolved' AND last_seen < ?"
            )
            deleted_occurrences = connection.execute(
                f"""
                DELETE FROM incident_occurrences
                WHERE occurred_at < ? OR incident_id IN ({expired_incident_filter})
                """,
                (cutoff, cutoff),
            ).rowcount
            deleted_deliveries = connection.execute(
                f"""
                DELETE FROM alert_deliveries
                WHERE created_at < ? OR incident_id IN ({expired_incident_filter})
                """,
                (cutoff, cutoff),
            ).rowcount
            deleted_incidents = connection.execute(
                "DELETE FROM incidents WHERE status = 'resolved' AND last_seen < ?",
                (cutoff,),
            ).rowcount
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

        deleted = {
            "incidents": deleted_incidents,
            "occurrences": deleted_occurrences,
            "deliveries": deleted_deliveries,
        }
        if any(deleted.values()):
            with self.connect() as vacuum_connection:
                vacuum_connection.execute("VACUUM")
        return deleted

    def create_user(
        self,
        *,
        display_name: str,
        email: str | None,
        alert_repeat_interval_seconds: int,
        alert_backoff_multiplier: float,
        slack_webhook_url: str | None,
        discord_webhook_url: str | None,
        telegram_bot_token: str | None = None,
        telegram_chat_id: str | None = None,
        generic_webhook_url: str | None = None,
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
                    slack_webhook_url, discord_webhook_url, telegram_bot_token,
                    telegram_chat_id, generic_webhook_url, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    telegram_bot_token,
                    telegram_chat_id,
                    generic_webhook_url,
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
                f"alert_backoff_multiplier, slack_webhook_url, discord_webhook_url, "
                f"telegram_bot_token, telegram_chat_id, generic_webhook_url "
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
                       CASE WHEN discord_webhook_url IS NULL THEN 0 ELSE 1 END AS discord_webhook_configured,
                       CASE WHEN telegram_bot_token IS NULL THEN 0 ELSE 1 END AS telegram_configured,
                       CASE WHEN generic_webhook_url IS NULL THEN 0 ELSE 1 END AS generic_webhook_configured
                FROM app_users ORDER BY created_at
                """
            ).fetchall()
            users = [dict(row) for row in rows]
            for user in users:
                user["slack_webhook_configured"] = bool(user["slack_webhook_configured"])
                user["discord_webhook_configured"] = bool(user["discord_webhook_configured"])
                user["telegram_configured"] = bool(user["telegram_configured"])
                user["generic_webhook_configured"] = bool(user["generic_webhook_configured"])
            return users

    def save_source_map(
        self,
        *,
        user_id: str,
        release: str,
        generated_file: str,
        content: str,
    ) -> None:
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO source_maps (user_id, release, generated_file, content, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(user_id, release, generated_file) DO UPDATE SET
                    content = excluded.content,
                    updated_at = excluded.updated_at
                """,
                (user_id, release, generated_file, content, timestamp(self.now_fn())),
            )

    def source_maps_for_release(
        self,
        user_id: str,
        release: str,
    ) -> dict[str, str]:
        with self.connect() as connection:
            rows = connection.execute(
                """
                SELECT generated_file, content FROM source_maps
                WHERE user_id = ? AND release = ?
                """,
                (user_id, release),
            ).fetchall()
            return {row["generated_file"]: row["content"] for row in rows}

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
        velocity_alert_threshold: int = 50,
        velocity_alert_window_seconds: int = 60,
        breadcrumbs: str = "[]",
        request_metadata: str = "{}",
    ) -> tuple[dict[str, Any], bool, str | None, bool]:
        now = self.now_fn()
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        expires = timestamp(now + timedelta(days=7))
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                INSERT INTO incidents (
                    id, fingerprint, user_id, kind, message, stack, url, environment,
                    release, first_seen_release, last_seen_release, request_metadata, proposal,
                    first_seen, last_seen, approval_token_hash,
                    approval_expires_at, notification_status, occurrences_since_last_alert,
                    last_notification_attempt_at, alert_count, breadcrumbs
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'sending', 1, ?, 0, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    request_metadata = CASE
                        WHEN excluded.request_metadata != '{}' THEN excluded.request_metadata
                        ELSE incidents.request_metadata
                    END,
                    occurrences = incidents.occurrences + 1,
                    occurrences_since_last_alert = incidents.occurrences_since_last_alert + 1,
                    breadcrumbs = CASE
                        WHEN excluded.breadcrumbs != '[]' THEN excluded.breadcrumbs
                        ELSE incidents.breadcrumbs
                    END
                WHERE incidents.user_id = excluded.user_id
                RETURNING *
                """,
                (
                    incident_id, incident_fingerprint, user_id, kind, message, stack, url,
                    environment, release, release, release, request_metadata, proposal,
                    timestamp(now), timestamp(now), token_hash, expires, timestamp(now),
                    breadcrumbs,
                ),
            ).fetchone()
            if row is None:
                raise RuntimeError("Incident fingerprint is already owned by another tenant")
            is_new = row["id"] == incident_id
            occurrence_incident_id = row["id"]
            connection.execute(
                "INSERT INTO incident_occurrences (incident_id, occurred_at) VALUES (?, ?)",
                (occurrence_incident_id, timestamp(now)),
            )
            window_start = timestamp(now - timedelta(seconds=velocity_alert_window_seconds))
            connection.execute(
                "DELETE FROM incident_occurrences WHERE occurred_at < ?",
                (window_start,),
            )
            recent_occurrences = connection.execute(
                """
                SELECT COUNT(*) AS count FROM incident_occurrences
                WHERE incident_id = ? AND occurred_at >= ?
                """,
                (occurrence_incident_id, window_start),
            ).fetchone()["count"]
            if not is_new:
                previous_release = row["release"]
                regression = (
                    row["status"] == "resolved"
                    and is_newer_release(previous_release, release)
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
                        SET status = 'regressed', release = ?, last_seen_release = ?,
                            backoff_count = 0,
                            alert_count = 0, occurrences_since_last_alert = 0, is_regression = 1,
                            notification_status = 'pending'
                        WHERE id = ?
                        """,
                        (release, release, row["id"]),
                    )
                connection.execute(
                    """
                    UPDATE incidents
                    SET release = ?, last_seen_release = COALESCE(?, last_seen_release)
                    WHERE id = ?
                    """,
                    (latest_release, release, row["id"]),
                )
                should_notify = False
                status = "pending" if regression else row["notification_status"]
                last_attempt = row["last_notification_attempt_at"]
                velocity_alert = recent_occurrences > velocity_alert_threshold
                if velocity_alert and row["last_velocity_alert_at"] is not None:
                    velocity_interval = self._reminder_interval(
                        row["fingerprint"], row["alert_count"], 60, alert_backoff_multiplier
                    )
                    velocity_due_at = timestamp(now - timedelta(seconds=velocity_interval))
                    velocity_alert = (
                        row["last_velocity_alert_at"] <= window_start
                        and row["last_velocity_alert_at"] <= velocity_due_at
                    )
                claim_expired = (
                    status == "sending"
                    and last_attempt is not None
                    and last_attempt
                    <= timestamp(now - timedelta(seconds=self.NOTIFICATION_CLAIM_TIMEOUT_SECONDS))
                )
                is_reminder = not regression and row["notifications_sent"] > 0
                if (
                    alert_enabled
                    and row["status"] not in {"acknowledged", "ignored"}
                    and (row["status"] != "resolved" or regression)
                ):
                    if regression:
                        should_notify = True
                    elif claim_expired:
                        should_notify = True
                    elif status == "sending":
                        should_notify = False
                    elif velocity_alert:
                        should_notify = True
                    elif status in {"pending", "disabled"}:
                        should_notify = True
                    elif alert_repeat_interval_seconds and last_attempt:
                        effective_interval = self._reminder_interval(
                            row["fingerprint"],
                            row["alert_count"],
                            alert_repeat_interval_seconds,
                            alert_backoff_multiplier,
                        )
                        due_at = now - timedelta(seconds=effective_interval)
                        should_notify = last_attempt <= timestamp(due_at)
                if should_notify:
                    # Claim the send inside this transaction to prevent duplicate reminders.
                    connection.execute(
                        """
                        UPDATE incidents
                        SET notification_status = 'sending', last_notification_attempt_at = ?,
                            last_velocity_alert_at = CASE WHEN ? THEN ? ELSE last_velocity_alert_at END
                        WHERE id = ?
                        """,
                        (timestamp(now), int(velocity_alert), timestamp(now), row["id"]),
                    )
                current = connection.execute(
                    "SELECT * FROM incidents WHERE id = ?", (row["id"],)
                ).fetchone()
                incident = dict(current)
                incident["alert_occurrences"] = current["occurrences_since_last_alert"]
                incident["alert_total_occurrences"] = current["occurrences"]
                incident["regression_alert"] = bool(current["is_regression"])
                incident["velocity_alert"] = velocity_alert
                incident["recent_occurrences"] = recent_occurrences
                incident["velocity_window_seconds"] = velocity_alert_window_seconds
                incident["is_reminder"] = is_reminder
                return incident, False, None, should_notify
            incident = dict(row)
            incident["alert_occurrences"] = 1
            incident["alert_total_occurrences"] = 1
            incident["regression_alert"] = False
            incident["velocity_alert"] = False
            incident["recent_occurrences"] = 1
            incident["velocity_window_seconds"] = velocity_alert_window_seconds
            incident["is_reminder"] = False
            return incident, True, token, True

    def set_notification_status(
        self,
        incident_id: str,
        status: str,
        alert_occurrences: int = 0,
        is_reminder: bool = False,
    ) -> None:
        with self.connect() as connection:
            if status in {"sent", "partial"}:
                connection.execute(
                    """
                    UPDATE incidents
                    SET notification_status = ?, last_notification_attempt_at = ?,
                        notifications_sent = notifications_sent + 1,
                        backoff_count = backoff_count + 1,
                        alert_count = alert_count + ?,
                        occurrences_since_last_alert = MAX(
                            0, occurrences_since_last_alert - ?
                        ),
                        last_alert_occurrences = ?,
                        is_regression = 0
                    WHERE id = ?
                    """,
                    (
                        status, timestamp(self.now_fn()), int(is_reminder),
                        alert_occurrences, alert_occurrences, incident_id,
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

    def record_alert_delivery(
        self,
        *,
        incident_id: str,
        user_id: str,
        channel: str,
        attempt: int,
        http_status: int | None,
        delivered: bool,
        error: str | None,
    ) -> None:
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO alert_deliveries (
                    incident_id, user_id, channel, attempt, http_status,
                    delivered, error, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id, user_id, channel, attempt, http_status,
                    int(delivered), error[:300] if error else None, timestamp(self.now_fn()),
                ),
            )

    def list_alert_deliveries(
        self,
        incident_id: str,
        user_id: str,
        limit: int = 100,
    ) -> list[dict[str, Any]] | None:
        with self.connect() as connection:
            incident = connection.execute(
                "SELECT 1 FROM incidents WHERE id = ? AND user_id = ?",
                (incident_id, user_id),
            ).fetchone()
            if incident is None:
                return None
            rows = connection.execute(
                """
                SELECT channel, attempt, http_status, delivered, error, created_at
                FROM alert_deliveries
                WHERE incident_id = ? AND user_id = ?
                ORDER BY id DESC LIMIT ?
                """,
                (incident_id, user_id, limit),
            ).fetchall()
            deliveries = [dict(row) for row in rows]
            for delivery in deliveries:
                delivery["delivered"] = bool(delivery["delivered"])
            return deliveries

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

    def update_ai_triage(
        self,
        incident_id: str,
        root_cause_hint: str,
        suggested_fix: str,
    ) -> bool:
        with self.connect() as connection:
            cursor = connection.execute(
                """
                UPDATE incidents
                SET root_cause_hint = ?, suggested_fix = ?
                WHERE id = ?
                """,
                (root_cause_hint[:500], suggested_fix[:500], incident_id),
            )
            return cursor.rowcount == 1

    def list(self, user_id: str, limit: int) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM incidents WHERE user_id = ? ORDER BY last_seen DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
            return [dict(row) for row in rows]

    def dashboard_incidents(
        self,
        user_id: str,
        *,
        status: str | None,
        environment: str | None,
        limit: int = 200,
    ) -> tuple[list[dict[str, Any]], list[str]]:
        now = self.now_fn()
        cutoff = timestamp(now - timedelta(hours=24, seconds=1))
        with self.connect() as connection:
            conditions = ["user_id = ?"]
            values: list[Any] = [user_id]
            if status:
                conditions.append("status = ?")
                values.append(status)
            if environment:
                conditions.append("environment = ?")
                values.append(environment)
            rows = connection.execute(
                f"""
                SELECT * FROM incidents
                WHERE {" AND ".join(conditions)}
                ORDER BY last_seen DESC LIMIT ?
                """,
                (*values, limit),
            ).fetchall()
            environments = [
                row["environment"]
                for row in connection.execute(
                    """
                    SELECT DISTINCT environment FROM incidents
                    WHERE user_id = ? AND environment IS NOT NULL AND environment != ''
                    ORDER BY environment
                    """,
                    (user_id,),
                ).fetchall()
            ]
            incidents = [dict(row) for row in rows]
            incident_ids = [incident["id"] for incident in incidents]
            if incident_ids:
                placeholders = ",".join("?" for _ in incident_ids)
                occurrence_rows = connection.execute(
                    f"""
                    SELECT occurrence.incident_id,
                           23 - CAST((julianday(?) - julianday(occurrence.occurred_at)) * 24
                               AS INTEGER) AS hour_index,
                           COUNT(*) AS count
                    FROM incident_occurrences AS occurrence
                    WHERE occurrence.incident_id IN ({placeholders})
                      AND occurrence.occurred_at >= ?
                    GROUP BY occurrence.incident_id, hour_index
                    """,
                    (timestamp(now), *incident_ids, cutoff),
                ).fetchall()
            else:
                occurrence_rows = []

        series: dict[str, list[int]] = {
            incident["id"]: [0] * 24 for incident in incidents
        }
        for occurrence in occurrence_rows:
            incident_series = series.get(occurrence["incident_id"])
            if incident_series is None:
                continue
            hour_index = occurrence["hour_index"]
            if 0 <= hour_index < 24:
                incident_series[hour_index] = occurrence["count"]
        for incident in incidents:
            incident["sparkline"] = series[incident["id"]]
            incident["occurrences_24h"] = sum(incident["sparkline"])
        return incidents, environments

    def dashboard_detail(
        self,
        incident_id: str,
        user_id: str,
    ) -> tuple[dict[str, Any], list[str]] | None:
        with self.connect() as connection:
            incident = connection.execute(
                "SELECT * FROM incidents WHERE id = ? AND user_id = ?",
                (incident_id, user_id),
            ).fetchone()
            if incident is None:
                return None
            occurrences = connection.execute(
                """
                SELECT occurred_at FROM incident_occurrences
                WHERE incident_id = ?
                ORDER BY occurred_at DESC LIMIT 100
                """,
                (incident_id,),
            ).fetchall()
        return dict(incident), [row["occurred_at"] for row in occurrences]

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
