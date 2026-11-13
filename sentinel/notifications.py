from __future__ import annotations

import json
import logging
import re
import smtplib
import ssl
from email.message import EmailMessage
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from sentinel.config import Settings

logger = logging.getLogger(__name__)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


def _send_webhook(provider: str, url: str, text: str) -> bool:
    parsed = urlsplit(url)
    if provider == "slack":
        if (
            parsed.scheme != "https"
            or parsed.hostname != "hooks.slack.com"
            or not parsed.path.startswith("/services/")
        ):
            return False
        payload = {
            "text": text.replace("<", "&lt;").replace(">", "&gt;"),
            "mrkdwn": False,
            "parse": "none",
        }
    elif provider == "discord":
        if (
            parsed.scheme != "https"
            or parsed.hostname not in {"discord.com", "discordapp.com"}
            or not parsed.path.startswith("/api/webhooks/")
        ):
            return False
        payload = {"content": text[:1900], "allowed_mentions": {"parse": []}}
    else:
        return False

    request = Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with build_opener(_NoRedirect()).open(request, timeout=10) as response:
            return 200 <= response.status < 300
    except HTTPError as error:
        error.close()
        return False
    except (URLError, OSError, TimeoutError):
        return False


def notify_new_incident(settings: Settings, incident: dict, token: str | None) -> str:
    if not any((settings.alert_email, settings.slack_webhook_url, settings.discord_webhook_url)):
        return "disabled"

    subject_kind = re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", incident["kind"])
    subject_text = re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", incident["message"][:100])
    regression = bool(incident.get("regression_alert"))
    reminder = incident.get("notifications_sent", 0) > 0 and not regression
    if regression:
        prefix = "[REGRESSION] "
    elif reminder:
        prefix = "[Runtime Error Sentinel] Reminder "
    else:
        prefix = "[Runtime Error Sentinel] "
    subject = f"{prefix}{subject_kind}: {subject_text}"
    seen_since_alert = incident.get("alert_occurrences", incident["occurrences"])
    total_occurrences = incident.get("alert_total_occurrences", incident["occurrences"])
    digest = f"Seen {seen_since_alert} times since last alert (Total: {total_occurrences})"
    alert_summary = digest if reminder else (
        f"Occurrences in this alert: {seen_since_alert} (Total: {total_occurrences})"
    )
    if reminder:
        subject = f"{subject} | {digest}"
    text = [
        "A recurring runtime error was reported." if reminder
        else "A new runtime error was reported.",
        "This incident has returned after being resolved." if regression else "",
        alert_summary,
        "",
        f"Incident: {incident['id']}",
        f"Kind: {incident['kind']}",
        f"Message: {incident['message']}",
        f"Suggested next step: {incident['proposal']}",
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

    outcomes = []
    if settings.alert_email:
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = settings.smtp_from
        message["To"] = settings.alert_email
        message.set_content(body)
        try:
            if settings.smtp_use_ssl:
                with smtplib.SMTP_SSL(
                    settings.smtp_host, settings.smtp_port, timeout=10,
                    context=ssl.create_default_context(),
                ) as client:
                    if settings.smtp_username:
                        client.login(settings.smtp_username, settings.smtp_password)
                    client.send_message(message)
            else:
                with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as client:
                    client.ehlo()
                    client.starttls(context=ssl.create_default_context())
                    client.ehlo()
                    if settings.smtp_username:
                        client.login(settings.smtp_username, settings.smtp_password)
                    client.send_message(message)
            outcomes.append(True)
        except (OSError, smtplib.SMTPException):
            logger.warning("Email notification failed for incident %s", incident["id"])
            outcomes.append(False)

    for provider, url in (
        ("slack", settings.slack_webhook_url),
        ("discord", settings.discord_webhook_url),
    ):
        if url:
            succeeded = _send_webhook(provider, url, f"{subject}\n\n{body}")
            outcomes.append(succeeded)
            if not succeeded:
                logger.warning("%s webhook notification failed for incident %s", provider, incident["id"])

    if all(outcomes):
        return "sent"
    if any(outcomes):
        return "partial"
    return "failed"
