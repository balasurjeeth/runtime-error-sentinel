from __future__ import annotations

import os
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
        )

    def validate(self) -> None:
        if len(self.ingest_api_key) < 32 or len(self.admin_api_key) < 32:
            raise RuntimeError("INGEST_API_KEY and ADMIN_API_KEY must each be at least 32 characters")
        if self.ingest_api_key == self.admin_api_key:
            raise RuntimeError("INGEST_API_KEY and ADMIN_API_KEY must be different")
        if not 1 <= self.smtp_port <= 65535:
            raise RuntimeError("SMTP_PORT must be between 1 and 65535")
        if self.alert_repeat_interval_seconds != 0 and not 60 <= self.alert_repeat_interval_seconds <= 31_536_000:
            raise RuntimeError(
                "ALERT_REPEAT_INTERVAL_SECONDS must be 0 (once) or between 60 and 31536000"
            )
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

    def prepare_database_directory(self) -> None:
        Path(self.database_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
