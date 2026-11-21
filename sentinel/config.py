from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Settings:
    ingest_api_key: str
    admin_api_key: str
    database_path: str
    allowed_origins: tuple[str, ...]
    public_base_url: str | None
    alert_email: str | None
    smtp_host: str | None
    smtp_port: int
    smtp_username: str | None
    smtp_password: str | None
    smtp_from: str | None
    smtp_use_ssl: bool
    alert_repeat_interval_seconds: int
    alert_backoff_multiplier: float
    slack_webhook_url: str | None
    discord_webhook_url: str | None
    telegram_bot_token: str | None
    telegram_chat_id: str | None
    generic_webhook_url: str | None
    velocity_alert_threshold: int
    velocity_alert_window_seconds: int
    retention_days: int
    ai_triage_model: str | None
    ai_triage_alert_wait_seconds: float

    @classmethod
    def from_env(cls) -> "Settings":
        def optional(name: str) -> str | None:
            value = os.getenv(name, "").strip()
            return value or None

        origins = tuple(
            origin.strip().rstrip("/")
            for origin in os.getenv("ALLOWED_ORIGINS", "").split(",")
            if origin.strip()
        )
        return cls(
            ingest_api_key=os.getenv("INGEST_API_KEY", ""),
            admin_api_key=os.getenv("ADMIN_API_KEY", ""),
            database_path=os.getenv("DATABASE_PATH", "./data/errors.db"),
            allowed_origins=origins,
            public_base_url=(optional("PUBLIC_BASE_URL") or "").rstrip("/") or None,
            alert_email=optional("ALERT_EMAIL"),
            smtp_host=optional("SMTP_HOST"),
            smtp_port=int(os.getenv("SMTP_PORT", "587")),
            smtp_username=optional("SMTP_USERNAME"),
            smtp_password=optional("SMTP_PASSWORD"),
            smtp_from=optional("SMTP_FROM"),
            smtp_use_ssl=os.getenv("SMTP_USE_SSL", "").lower() in {"1", "true", "yes"},
            alert_repeat_interval_seconds=int(os.getenv("ALERT_REPEAT_INTERVAL_SECONDS", "0")),
            alert_backoff_multiplier=float(os.getenv("ALERT_BACKOFF_MULTIPLIER", "2.0")),
            slack_webhook_url=optional("SLACK_WEBHOOK_URL"),
            discord_webhook_url=optional("DISCORD_WEBHOOK_URL"),
            telegram_bot_token=optional("TELEGRAM_BOT_TOKEN"),
            telegram_chat_id=optional("TELEGRAM_CHAT_ID"),
            generic_webhook_url=optional("GENERIC_WEBHOOK_URL"),
            velocity_alert_threshold=int(os.getenv("VELOCITY_ALERT_THRESHOLD", "50")),
            velocity_alert_window_seconds=int(os.getenv("VELOCITY_ALERT_WINDOW_SECONDS", "60")),
            retention_days=int(os.getenv("RETENTION_DAYS", "30")),
            ai_triage_model=optional("AI_TRIAGE_MODEL"),
            ai_triage_alert_wait_seconds=float(os.getenv("AI_TRIAGE_ALERT_WAIT_SECONDS", "2")),
        )

    def validate(self) -> None:
        if len(self.ingest_api_key) < 32 or len(self.admin_api_key) < 32:
            raise RuntimeError("INGEST_API_KEY and ADMIN_API_KEY must each be at least 32 characters")
        if self.ingest_api_key == self.admin_api_key:
            raise RuntimeError("INGEST_API_KEY and ADMIN_API_KEY must be different")
        if not 1 <= self.smtp_port <= 65535:
            raise RuntimeError("SMTP_PORT must be between 1 and 65535")
        if self.alert_repeat_interval_seconds != 0 and not (
            60 <= self.alert_repeat_interval_seconds <= 31_536_000
        ):
            raise RuntimeError(
                "ALERT_REPEAT_INTERVAL_SECONDS must be 0 (once) or between 60 and 31536000"
            )
        if not 1.0 <= self.alert_backoff_multiplier <= 10.0:
            raise RuntimeError("ALERT_BACKOFF_MULTIPLIER must be between 1.0 and 10.0")
        if self.velocity_alert_threshold < 1:
            raise RuntimeError("VELOCITY_ALERT_THRESHOLD must be at least 1")
        if not 1 <= self.velocity_alert_window_seconds <= 3600:
            raise RuntimeError("VELOCITY_ALERT_WINDOW_SECONDS must be between 1 and 3600")
        if not 1 <= self.retention_days <= 3650:
            raise RuntimeError("RETENTION_DAYS must be between 1 and 3650")
        if self.ai_triage_model and (
            len(self.ai_triage_model) > 200
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]*", self.ai_triage_model)
        ):
            raise RuntimeError("AI_TRIAGE_MODEL contains unsupported characters")
        if not 0 <= self.ai_triage_alert_wait_seconds <= 10:
            raise RuntimeError("AI_TRIAGE_ALERT_WAIT_SECONDS must be between 0 and 10")
        if bool(self.telegram_bot_token) != bool(self.telegram_chat_id):
            raise RuntimeError("TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID must be configured together")
        if self.telegram_bot_token and not _TELEGRAM_TOKEN.fullmatch(self.telegram_bot_token):
            raise RuntimeError("TELEGRAM_BOT_TOKEN has an invalid format")
        if self.alert_email and not (self.smtp_host and self.smtp_from):
            raise RuntimeError("ALERT_EMAIL requires SMTP_HOST and SMTP_FROM")
        if bool(self.smtp_username) != bool(self.smtp_password):
            raise RuntimeError("SMTP_USERNAME and SMTP_PASSWORD must be configured together")
        if self.public_base_url:
            public_url = urlsplit(self.public_base_url)
            if public_url.scheme != "https" or not public_url.netloc or public_url.path not in {"", "/"}:
                raise RuntimeError("PUBLIC_BASE_URL must be an HTTPS origin")
        for origin in self.allowed_origins:
            parsed = urlsplit(origin)
            if (
                origin == "*"
                or parsed.scheme not in {"http", "https"}
                or not parsed.netloc
                or parsed.username
                or parsed.password
                or parsed.path
                or parsed.query
                or parsed.fragment
            ):
                raise RuntimeError("ALLOWED_ORIGINS must contain exact HTTP(S) origins, not wildcards")
        for provider, url in (
            ("Slack", self.slack_webhook_url),
            ("Discord", self.discord_webhook_url),
        ):
            if url:
                _validate_webhook_url(provider, url)
        if self.generic_webhook_url:
            _validate_generic_webhook_url(self.generic_webhook_url)

    def prepare_database_directory(self) -> None:
        Path(self.database_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)


def _validate_webhook_url(provider: str, url: str) -> None:
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.port not in {None, 443}
        or len(url) > 2048
    ):
        raise RuntimeError(f"{provider} webhook URL must be an HTTPS URL without credentials or query")
    if provider == "Slack":
        valid = parsed.hostname == "hooks.slack.com" and parsed.path.startswith("/services/")
    else:
        valid = (
            parsed.hostname in {"discord.com", "discordapp.com"}
            and parsed.path.startswith("/api/webhooks/")
        )
    if not valid:
        raise RuntimeError(f"Invalid {provider} webhook URL")


_TELEGRAM_TOKEN = re.compile(r"\d{6,12}:[A-Za-z0-9_-]{20,}")


def _validate_generic_webhook_url(url: str) -> None:
    parsed = urlsplit(url)
    try:
        address = ipaddress.ip_address(parsed.hostname or "")
    except ValueError:
        address = None
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.port not in {None, 443}
        or len(url) > 2048
        or parsed.hostname.lower() in {"localhost", "metadata.google.internal"}
        or parsed.hostname.lower().endswith((".localhost", ".local", ".internal"))
        or (address is not None and not address.is_global)
    ):
        raise RuntimeError("GENERIC_WEBHOOK_URL must be a public HTTPS URL without credentials or query")
