from __future__ import annotations

import ipaddress
import json
import logging
import re
import smtplib
import socket
import ssl
import time
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Callable, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from sentinel.config import Settings

logger = logging.getLogger(__name__)
MAX_ATTEMPTS = 3


@dataclass(frozen=True)
class DeliveryAttempt:
    channel: str
    attempt: int
    http_status: int | None
    delivered: bool
    error: str | None = None
    retryable: bool = False


class Notifier(Protocol):
    channel: str

    def deliver(
        self,
        subject: str,
        body: str,
        on_attempt: Callable[[DeliveryAttempt], None] | None = None,
    ) -> list[DeliveryAttempt]:
        ...


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


def _failure_is_retryable(result: DeliveryAttempt) -> bool:
    return result.retryable


def _retry_pause(attempt: int) -> None:
    time.sleep(min(0.1 * (2 ** (attempt - 1)), 0.4))


def _run_retries(
    send: Callable[[int], DeliveryAttempt],
    on_attempt: Callable[[DeliveryAttempt], None] | None = None,
) -> list[DeliveryAttempt]:
    results = []
    for attempt in range(1, MAX_ATTEMPTS + 1):
        result = send(attempt)
        results.append(result)
        if on_attempt:
            on_attempt(result)
        if result.delivered or not _failure_is_retryable(result):
            break
        if attempt < MAX_ATTEMPTS:
            _retry_pause(attempt)
    return results


def _generic_endpoint_is_public(url: str) -> bool:
    hostname = urlsplit(url).hostname
    if not hostname:
        return False
    try:
        addresses = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    except OSError:
        return False
    if not addresses:
        return False
    for address in addresses:
        try:
            if not ipaddress.ip_address(address[4][0]).is_global:
                return False
        except ValueError:
            return False
    return True


def _webhook_payload(provider: str, text: str, chat_id: str | None = None) -> dict | None:
    if provider == "slack":
        return {
            "text": text.replace("<", "&lt;").replace(">", "&gt;"),
            "mrkdwn": False,
            "parse": "none",
        }
    if provider == "discord":
        return {"content": text[:1900], "allowed_mentions": {"parse": []}}
    if provider == "telegram":
        return {"chat_id": chat_id, "text": text[:4000], "disable_web_page_preview": True}
    if provider == "generic":
        return {"text": text[:16_000]}
    return None


def _send_webhook_attempt(
    provider: str,
    url: str,
    text: str,
    attempt: int = 1,
    chat_id: str | None = None,
) -> DeliveryAttempt:
    parsed = urlsplit(url)
    valid = False
    if provider == "slack":
        valid = (
            parsed.scheme == "https"
            and parsed.hostname == "hooks.slack.com"
            and parsed.path.startswith("/services/")
        )
    elif provider == "discord":
        valid = (
            parsed.scheme == "https"
            and parsed.hostname in {"discord.com", "discordapp.com"}
            and parsed.path.startswith("/api/webhooks/")
        )
    elif provider == "telegram":
        valid = (
            parsed.scheme == "https"
            and parsed.hostname == "api.telegram.org"
            and parsed.path.startswith("/bot")
            and parsed.path.endswith("/sendMessage")
        )
    elif provider == "generic":
        valid = (
            parsed.scheme == "https"
            and parsed.hostname is not None
            and parsed.port in {None, 443}
            and not parsed.username
            and not parsed.password
            and not parsed.query
            and not parsed.fragment
            and _generic_endpoint_is_public(url)
        )
    payload = _webhook_payload(provider, text, chat_id)
    if not valid or payload is None:
        return DeliveryAttempt(provider, attempt, None, False, "invalid webhook destination")

    request = Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with build_opener(_NoRedirect()).open(request, timeout=10) as response:
            status = response.status
            return DeliveryAttempt(
                provider, attempt, status, 200 <= status < 300,
                None if 200 <= status < 300 else f"HTTP {status}",
                status == 429 or status >= 500,
            )
    except HTTPError as error:
        status = error.code
        error.close()
        return DeliveryAttempt(
            provider,
            attempt,
            status,
            False,
            f"HTTP {status}",
            status == 429 or status >= 500,
        )
    except (URLError, OSError, TimeoutError):
        return DeliveryAttempt(provider, attempt, None, False, "connection error", True)


def _send_webhook(provider: str, url: str, text: str) -> bool:
    return _send_webhook_attempt(provider, url, text).delivered


class WebhookNotifier:
    def __init__(
        self,
        channel: str,
        url: str,
        chat_id: str | None = None,
    ):
        self.channel = channel
        self.url = url
        self.chat_id = chat_id

    def deliver(
        self,
        subject: str,
        body: str,
        on_attempt: Callable[[DeliveryAttempt], None] | None = None,
    ) -> list[DeliveryAttempt]:
        text = f"{subject}\n\n{body}"
        return _run_retries(
            lambda attempt: _send_webhook_attempt(
                self.channel, self.url, text, attempt, self.chat_id
            ),
            on_attempt,
        )


class EmailNotifier:
    channel = "email"

    def __init__(self, settings: Settings):
        self.settings = settings

    def _send(self, subject: str, body: str, attempt: int) -> DeliveryAttempt:
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = self.settings.smtp_from
        message["To"] = self.settings.alert_email
        message.set_content(body)
        try:
            if self.settings.smtp_use_ssl:
                with smtplib.SMTP_SSL(
                    self.settings.smtp_host,
                    self.settings.smtp_port,
                    timeout=10,
                    context=ssl.create_default_context(),
                ) as client:
                    if self.settings.smtp_username:
                        client.login(self.settings.smtp_username, self.settings.smtp_password)
                    refused = client.send_message(message)
            else:
                with smtplib.SMTP(
                    self.settings.smtp_host, self.settings.smtp_port, timeout=10
                ) as client:
                    client.ehlo()
                    client.starttls(context=ssl.create_default_context())
                    client.ehlo()
                    if self.settings.smtp_username:
                        client.login(self.settings.smtp_username, self.settings.smtp_password)
                    refused = client.send_message(message)
            if refused:
                return DeliveryAttempt(self.channel, attempt, None, False, "recipient refused")
            return DeliveryAttempt(self.channel, attempt, None, True)
        except smtplib.SMTPResponseException as error:
            return DeliveryAttempt(
                self.channel,
                attempt,
                None,
                False,
                f"SMTP {error.smtp_code}",
                400 <= error.smtp_code < 500,
            )
        except (OSError, smtplib.SMTPException):
            return DeliveryAttempt(
                self.channel, attempt, None, False, "SMTP connection error", True
            )

    def deliver(
        self,
        subject: str,
        body: str,
        on_attempt: Callable[[DeliveryAttempt], None] | None = None,
    ) -> list[DeliveryAttempt]:
        return _run_retries(
            lambda attempt: self._send(subject, body, attempt),
            on_attempt,
        )


def _build_notifiers(settings: Settings) -> list[Notifier]:
    notifiers: list[Notifier] = []
    if settings.alert_email:
        notifiers.append(EmailNotifier(settings))
    for channel, url in (
        ("slack", settings.slack_webhook_url),
        ("discord", settings.discord_webhook_url),
        ("generic", settings.generic_webhook_url),
    ):
        if url:
            notifiers.append(WebhookNotifier(channel, url))
    if settings.telegram_bot_token and settings.telegram_chat_id:
        endpoint = (
            f"https://api.telegram.org/bot{settings.telegram_bot_token}/sendMessage"
        )
        notifiers.append(
            WebhookNotifier("telegram", endpoint, settings.telegram_chat_id)
        )
    return notifiers


def notify_new_incident(
    settings: Settings,
    incident: dict,
    token: str | None,
    on_delivery: Callable[[DeliveryAttempt], None] | None = None,
) -> str:
    notifiers = _build_notifiers(settings)
    if not notifiers:
        return "disabled"

    subject_kind = re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", incident["kind"])
    subject_text = re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", incident["message"][:100])
    regression = bool(incident.get("regression_alert"))
    velocity = bool(incident.get("velocity_alert"))
    reminder = incident.get("notifications_sent", 0) > 0 and not regression and not velocity
    if regression:
        prefix = "[REGRESSION] "
    elif velocity:
        prefix = "[VELOCITY] "
    elif reminder:
        prefix = "[Runtime Error Sentinel] Reminder "
    else:
        prefix = "[Runtime Error Sentinel] "
    subject = f"{prefix}{subject_kind}: {subject_text}"
    seen_since_alert = incident.get("alert_occurrences", incident["occurrences"])
    total_occurrences = incident.get("alert_total_occurrences", incident["occurrences"])
    digest = f"Seen {seen_since_alert} times since last alert (Total: {total_occurrences})"
    if velocity:
        alert_summary = (
            f"High error rate detected: {incident.get('recent_occurrences')} occurrences "
            f"in the last {incident.get('velocity_window_seconds')} seconds."
        )
    elif reminder:
        alert_summary = digest
    else:
        alert_summary = f"Occurrences in this alert: {seen_since_alert} (Total: {total_occurrences})"
    if reminder:
        subject = f"{subject} | {digest}"
    text = [
        "A high-rate runtime error was detected." if velocity else (
            "A recurring runtime error was reported." if reminder
            else "A new runtime error was reported."
        ),
        "Priority: HIGH" if regression else "",
        "This incident has returned after being resolved." if regression else "",
        alert_summary,
        "",
        f"Incident: {incident['id']}",
        f"Kind: {incident['kind']}",
        f"Message: {incident['message']}",
        f"Suggested next step: {incident['proposal']}",
        (
            f"AI root-cause hint: {incident['root_cause_hint']}"
            if incident.get("root_cause_hint") else ""
        ),
        (
            f"AI suggested fix: {incident['suggested_fix']}"
            if incident.get("suggested_fix") else ""
        ),
        "",
        "No code was changed. Only the owner can approve or reject this proposal.",
    ]
    if incident.get("url"):
        text.append(f"Page: {incident['url']}")
    if settings.public_base_url and token:
        approval_url = (
            f"{settings.public_base_url}/approve/{quote(incident['id'], safe='')}"
            f"#{quote('token', safe='')}={quote(token, safe='')}"
        )
        text.extend(["", f"Read-only incident details: {approval_url}"])
    else:
        text.extend(["", "Use your owner admin key to review and approve incidents."])
    body = "\n".join(line for line in text if line is not None)

    channel_results = []
    for notifier in notifiers:
        attempts = notifier.deliver(subject, body, on_delivery)
        succeeded = bool(attempts and attempts[-1].delivered)
        channel_results.append(succeeded)
        if not succeeded:
            logger.warning(
                "%s notification failed for incident %s",
                notifier.channel,
                incident["id"],
            )

    if all(channel_results):
        return "sent"
    if any(channel_results):
        return "partial"
    return "failed"
