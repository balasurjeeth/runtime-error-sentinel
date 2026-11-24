from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sentinel.config import (
    _TELEGRAM_TOKEN,
    _validate_generic_webhook_url,
    _validate_webhook_url,
)


class Breadcrumb(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str = Field(pattern="^(click|console.warn|fetch|xhr)$")
    message: str | None = Field(default=None, max_length=500)
    url: str | None = Field(default=None, max_length=2048)
    method: str | None = Field(default=None, max_length=16)
    status: int | None = Field(default=None, ge=100, le=599)


class RequestMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    method: str = Field(min_length=1, max_length=16)
    route: str = Field(min_length=1, max_length=2048)
    status_code: int = Field(ge=100, le=599)
    headers: dict[str, str] = Field(default_factory=dict, max_length=50)

    @field_validator("headers")
    @classmethod
    def limit_header_lengths(cls, value: dict[str, str]) -> dict[str, str]:
        if any(len(name) > 100 or len(content) > 2000 for name, content in value.items()):
            raise ValueError("Request header names or values are too long")
        return value


class ErrorReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str = Field(min_length=1, max_length=80)
    message: str = Field(min_length=1, max_length=2000)
    stack: str | None = Field(default=None, max_length=16000)
    url: str | None = Field(default=None, max_length=2048)
    environment: str | None = Field(default=None, max_length=80)
    release: str | None = Field(default=None, max_length=120)
    request_metadata: RequestMetadata | None = None
    breadcrumbs: list[Breadcrumb] = Field(default_factory=list, max_length=20)


class BeaconErrorReport(ErrorReport):
    project_token: str = Field(min_length=32, max_length=128)


class ApprovalDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: str = Field(pattern="^(approve|reject)$")


class IncidentStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str = Field(pattern="^(open|acknowledged|resolved|ignored)$")


class ApprovalToken(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=20, max_length=128)


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    display_name: str = Field(min_length=1, max_length=100)
    email: str | None = Field(
        default=None,
        min_length=6,
        max_length=254,
        pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$",
    )
    alert_repeat_interval_seconds: int = Field(default=0, ge=0, le=31_536_000)
    alert_backoff_multiplier: float = Field(default=2.0, ge=1.0, le=10.0)
    slack_webhook_url: str | None = Field(default=None, max_length=2048)
    discord_webhook_url: str | None = Field(default=None, max_length=2048)
    telegram_bot_token: str | None = Field(default=None, max_length=128)
    telegram_chat_id: str | None = Field(default=None, max_length=128)
    generic_webhook_url: str | None = Field(default=None, max_length=2048)

    @field_validator("display_name")
    @classmethod
    def display_name_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Display name must not be blank")
        return value

    @model_validator(mode="after")
    def validate_reminder_interval(self):
        interval = self.alert_repeat_interval_seconds
        if interval != 0 and interval < 60:
            raise ValueError("Reminder interval must be 0 or at least 60 seconds")
        if not any((
            self.email,
            self.slack_webhook_url,
            self.discord_webhook_url,
            self.telegram_bot_token,
            self.generic_webhook_url,
        )):
            raise ValueError("At least one notification destination is required")
        if bool(self.telegram_bot_token) != bool(self.telegram_chat_id):
            raise ValueError("Telegram bot token and chat ID must be configured together")
        if self.telegram_bot_token and not _TELEGRAM_TOKEN.fullmatch(self.telegram_bot_token):
            raise ValueError("Invalid Telegram bot token")
        for provider, url in (
            ("Slack", self.slack_webhook_url),
            ("Discord", self.discord_webhook_url),
        ):
            if url:
                try:
                    _validate_webhook_url(provider, url)
                except RuntimeError as error:
                    raise ValueError(str(error)) from error
        if self.generic_webhook_url:
            try:
                _validate_generic_webhook_url(self.generic_webhook_url)
            except RuntimeError as error:
                raise ValueError(str(error)) from error
        return self
