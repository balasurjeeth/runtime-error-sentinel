from __future__ import annotations

import logging
import re
import smtplib
import ssl
from email.message import EmailMessage
from urllib.parse import quote

from sentinel.config import Settings

logger = logging.getLogger(__name__)


def notify_new_incident(settings: Settings, incident: dict, token: str | None) -> str:
    if not settings.alert_email:
        return "disabled"

    message = EmailMessage()
    subject_kind = re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", incident["kind"])
    subject_text = re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", incident["message"][:100])
    reminder = " Reminder" if incident.get("notifications_sent", 0) else ""
    message["Subject"] = f"[Runtime Error Sentinel]{reminder} {subject_kind}: {subject_text}"
    message["From"] = settings.smtp_from
    message["To"] = settings.alert_email
    text = [
        "A recurring runtime error was reported." if reminder
        else "A new runtime error was reported.",
        "",
        f"Incident: {incident['id']}",
        f"Kind: {incident['kind']}",
        f"Message: {incident['message']}",
        f"Occurrences: {incident['occurrences']}",
        f"Suggested next step: {incident['proposal']}",
        "",
        "No code was changed. This suggestion is pending your explicit approval.",
    ]
    if incident.get("url"):
        text.append(f"Page: {incident['url']}")
    if settings.public_base_url and token:
        approval_url = (
            f"{settings.public_base_url}/approve/{quote(incident['id'], safe='')}"
            f"#{quote('token', safe='')}={quote(token, safe='')}"
        )
        text.extend(["", f"Review and decide: {approval_url}"])
    else:
        text.extend(["", "Review incidents using the private admin API."])
    message.set_content("\n".join(text))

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
        return "sent"
    except (OSError, smtplib.SMTPException):
        logger.exception("Failed to send incident notification for %s", incident["id"])
        return "failed"
