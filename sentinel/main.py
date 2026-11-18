from __future__ import annotations

import html
import hmac
import logging
import secrets
import sqlite3
import uuid
from contextlib import asynccontextmanager
from dataclasses import replace
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse

from sentinel.analysis import fingerprint, sanitize_url, suggest_fix
from sentinel.config import Settings
from sentinel.database import Database
from sentinel.models import (
    ApprovalDecision,
    ApprovalToken,
    ErrorReport,
    IncidentStatusUpdate,
    UserCreate,
)
from sentinel.notifications import notify_new_incident

logger = logging.getLogger("sentinel")
MAX_REQUEST_BYTES = 24 * 1024


class RequestSizeLimitMiddleware:
    def __init__(self, app, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body.extend(message.get("body", b""))
            if len(body) > self.max_bytes:
                response = JSONResponse({"detail": "Request body too large"}, status_code=413)
                await response(scope, receive, send)
                return
            if not message.get("more_body", False):
                break

        sent = False

        async def replay_body():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return {"type": "http.disconnect"}

        await self.app(scope, replay_body, send)


def public_incident(incident: dict[str, Any]) -> dict[str, Any]:
    return {
        key: incident[key]
        for key in (
            "id", "kind", "message", "stack", "url", "environment", "release",
            "proposal", "first_seen", "last_seen", "occurrences",
            "approval_status", "notification_status", "notifications_sent",
            "status", "occurrences_since_last_alert", "last_alert_occurrences",
            "backoff_count", "alert_count", "is_regression",
        )
    }


def create_app(settings: Settings | None = None, database: Database | None = None) -> FastAPI:
    config = settings or Settings.from_env()
    db = database or Database(config.database_path)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        config.validate()
        config.prepare_database_directory()
        db.initialize(
            default_name="Default owner",
            default_email=config.alert_email,
            ingest_api_key=config.ingest_api_key,
            admin_api_key=config.admin_api_key,
            alert_repeat_interval_seconds=config.alert_repeat_interval_seconds,
            alert_backoff_multiplier=config.alert_backoff_multiplier,
            slack_webhook_url=config.slack_webhook_url,
            discord_webhook_url=config.discord_webhook_url,
            telegram_bot_token=config.telegram_bot_token,
            telegram_chat_id=config.telegram_chat_id,
            generic_webhook_url=config.generic_webhook_url,
        )
        yield

    app = FastAPI(
        title="Runtime Error Sentinel",
        version="0.1.0",
        description="Collect and triage runtime errors with explicit approval before remediation.",
        lifespan=lifespan,
    )
    app.state.database = db
    if config.allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(config.allowed_origins),
            allow_methods=["GET", "POST"],
            allow_headers=["Content-Type", "X-Ingest-Key", "X-Admin-Key"],
        )

    app.add_middleware(RequestSizeLimitMiddleware, max_bytes=MAX_REQUEST_BYTES)

    def require_key(provided: str | None, expected: str, header_name: str) -> None:
        if not expected:
            raise HTTPException(status_code=503, detail="Service credentials are not configured")
        if provided is None or not hmac.compare_digest(
            provided.encode("utf-8"), expected.encode("utf-8")
        ):
            raise HTTPException(status_code=401, detail=f"Invalid {header_name}")

    def ingest_auth(
        key: Annotated[str | None, Header(alias="X-Ingest-Key")] = None,
    ) -> dict[str, Any]:
        if key is None:
            raise HTTPException(status_code=401, detail="Invalid ingest key")
        user = db.get_user_by_key(key, "ingest")
        if user is None:
            raise HTTPException(status_code=401, detail="Invalid ingest key")
        return user

    def admin_auth(
        key: Annotated[str | None, Header(alias="X-Admin-Key")] = None,
    ) -> dict[str, Any]:
        if key is None:
            raise HTTPException(status_code=401, detail="Invalid admin key")
        user = db.get_user_by_key(key, "admin")
        if user is None:
            raise HTTPException(status_code=401, detail="Invalid admin key")
        return user

    def platform_auth(
        key: Annotated[str | None, Header(alias="X-Admin-Key")] = None,
    ) -> None:
        require_key(key, config.admin_api_key, "platform admin key")

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/errors", status_code=202)
    def report_error(
        report: ErrorReport,
        user: dict[str, Any] = Depends(ingest_auth),
    ) -> dict[str, Any]:
        clean_url = sanitize_url(report.url)
        # 2026-11-11: Identical errors from different owners remain separate incidents.
        incident, is_new, token, should_notify = db.record(
            incident_id=str(uuid.uuid4()),
            incident_fingerprint=fingerprint(
                report.kind, report.message, report.stack, tenant_id=user["id"]
            ),
            kind=report.kind,
            message=report.message.strip(),
            stack=report.stack,
            url=clean_url,
            environment=report.environment,
            release=report.release,
            proposal=suggest_fix(report.kind, report.message, report.stack),
            user_id=user["id"],
            alert_enabled=bool(
                user["email"]
                or user["slack_webhook_url"]
                or user["discord_webhook_url"]
                or user["telegram_bot_token"]
                or user["generic_webhook_url"]
            ),
            alert_repeat_interval_seconds=user["alert_repeat_interval_seconds"],
            alert_backoff_multiplier=user["alert_backoff_multiplier"],
            velocity_alert_threshold=config.velocity_alert_threshold,
            velocity_alert_window_seconds=config.velocity_alert_window_seconds,
        )
        if should_notify:
            user_settings = replace(
                config,
                alert_email=user["email"],
                alert_repeat_interval_seconds=user["alert_repeat_interval_seconds"],
                alert_backoff_multiplier=user["alert_backoff_multiplier"],
                slack_webhook_url=user["slack_webhook_url"],
                discord_webhook_url=user["discord_webhook_url"],
                telegram_bot_token=user["telegram_bot_token"],
                telegram_chat_id=user["telegram_chat_id"],
                generic_webhook_url=user["generic_webhook_url"],
                velocity_alert_threshold=config.velocity_alert_threshold,
                velocity_alert_window_seconds=config.velocity_alert_window_seconds,
            )
            notification_status = notify_new_incident(
                user_settings,
                incident,
                token,
                on_delivery=lambda attempt: db.record_alert_delivery(
                    incident_id=incident["id"],
                    user_id=user["id"],
                    channel=attempt.channel,
                    attempt=attempt.attempt,
                    http_status=attempt.http_status,
                    delivered=attempt.delivered,
                    error=attempt.error,
                ),
            )
            db.set_notification_status(
                incident["id"],
                notification_status,
                alert_occurrences=incident["alert_occurrences"],
                is_reminder=incident["is_reminder"],
            )
            incident = db.get(incident["id"])
            if incident is None:
                raise RuntimeError("Incident disappeared while updating notification status")
            if notification_status == "failed":
                logger.error("Incident %s was stored but all notification channels failed", incident["id"])
        return {"incident": public_incident(incident), "created": is_new}

    @app.get("/v1/errors")
    def list_errors(
        user: dict[str, Any] = Depends(admin_auth),
        limit: Annotated[int, Query(ge=1, le=100)] = 50,
    ) -> dict[str, Any]:
        incidents = db.list(user["id"], limit)
        return {"incidents": [public_incident(item) for item in incidents]}

    @app.get("/v1/errors/{incident_id}")
    def get_error(
        incident_id: str,
        user: dict[str, Any] = Depends(admin_auth),
    ) -> dict[str, Any]:
        incident = db.get(incident_id, user["id"])
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return {"incident": public_incident(incident)}

    @app.get("/v1/errors/{incident_id}/deliveries")
    def get_alert_deliveries(
        incident_id: str,
        user: dict[str, Any] = Depends(admin_auth),
        limit: Annotated[int, Query(ge=1, le=100)] = 100,
    ) -> dict[str, Any]:
        deliveries = db.list_alert_deliveries(incident_id, user["id"], limit)
        if deliveries is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return {"incident_id": incident_id, "deliveries": deliveries}

    @app.post("/v1/errors/{incident_id}/approval")
    def admin_decide(
        incident_id: str,
        decision: ApprovalDecision,
        user: dict[str, Any] = Depends(admin_auth),
    ) -> dict[str, str]:
        result = db.decide_as_admin(incident_id, user["id"], decision.decision)
        if result != "ok":
            raise HTTPException(status_code=404, detail="Incident not found or already decided")
        return {"incident_id": incident_id, "approval_status": f"{decision.decision}d"}

    @app.post("/v1/errors/{incident_id}/status")
    def update_incident_status(
        incident_id: str,
        update: IncidentStatusUpdate,
        user: dict[str, Any] = Depends(admin_auth),
    ) -> dict[str, str]:
        if not db.update_status(incident_id, user["id"], update.status):
            raise HTTPException(status_code=404, detail="Incident not found")
        return {"incident_id": incident_id, "status": update.status}

    @app.get("/v1/users", dependencies=[Depends(platform_auth)])
    def list_users() -> dict[str, Any]:
        return {"users": db.list_users()}

    @app.post("/v1/users", status_code=201, dependencies=[Depends(platform_auth)])
    def create_user(user: UserCreate, response: Response) -> dict[str, Any]:
        if user.email and not (config.smtp_host and config.smtp_from):
            raise HTTPException(
                status_code=503,
                detail="Configure SMTP_HOST and SMTP_FROM before creating email-notifying users",
            )
        try:
            created = db.create_user(
                display_name=user.display_name.strip(),
                email=user.email.strip().lower() if user.email else None,
                alert_repeat_interval_seconds=user.alert_repeat_interval_seconds,
                alert_backoff_multiplier=user.alert_backoff_multiplier,
                slack_webhook_url=user.slack_webhook_url,
                discord_webhook_url=user.discord_webhook_url,
                telegram_bot_token=user.telegram_bot_token,
                telegram_chat_id=user.telegram_chat_id,
                generic_webhook_url=user.generic_webhook_url,
            )
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Could not create user") from None
        response.headers["Cache-Control"] = "no-store"
        created["slack_webhook_configured"] = bool(user.slack_webhook_url)
        created["discord_webhook_configured"] = bool(user.discord_webhook_url)
        created["telegram_configured"] = bool(user.telegram_bot_token)
        created["generic_webhook_configured"] = bool(user.generic_webhook_url)
        return created

    @app.get("/approve/{incident_id}", response_class=HTMLResponse)
    def approval_page(incident_id: str):
        nonce = secrets.token_urlsafe(16)
        safe_id = html.escape(incident_id, quote=True)
        return HTMLResponse(
            f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'">
<title>Review error proposal</title><body style="font:16px system-ui;max-width:42rem;margin:3rem auto;padding:0 1rem">
<main id="review"><h1>Review suggested next step</h1><p>Validating your approval link...</p></main>
<script nonce="{nonce}">
(function () {{
  var token = new URLSearchParams(location.hash.slice(1)).get("token") || "";
  history.replaceState(null, "", location.pathname);
  var panel = document.getElementById("review");
  if (!token) {{
    panel.textContent = "This approval link is missing its token. Open the complete link from your email.";
    return;
  }}
  fetch("/approve/{safe_id}/details", {{
    method: "POST",
    headers: {{ "Content-Type": "application/json" }},
    body: JSON.stringify({{ token: token }})
  }}).then(function (response) {{
    if (!response.ok) throw new Error(response.status === 410 ? "This link has expired or was already decided." : "This approval link is invalid.");
    return response.json();
  }}).then(function (incident) {{
    panel.replaceChildren();
    var title = document.createElement("h1");
    title.textContent = "Review suggested next step";
    panel.appendChild(title);
    [incident.kind + ": " + incident.message, incident.proposal,
      "No code will be changed by this service. This link is read-only; only the owner can approve or reject using their admin key."].forEach(function (text) {{
      var paragraph = document.createElement("p");
      paragraph.textContent = text;
      panel.appendChild(paragraph);
    }});
  }}).catch(function (error) {{
    panel.textContent = error.message;
  }});
}})();
</script></body></html>""",
            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
        )

    @app.post("/approve/{incident_id}/details")
    def approval_details(incident_id: str, approval_token: ApprovalToken):
        incident = db.get(incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="Approval link is invalid")
        result = db.check_token(incident_id, approval_token.token)
        if result == "invalid":
            raise HTTPException(status_code=404, detail="Approval link is invalid")
        if result == "expired":
            raise HTTPException(status_code=410, detail="Approval link has expired")
        if result == "already_decided":
            raise HTTPException(status_code=410, detail="This proposal has already been decided")
        return {
            "kind": incident["kind"],
            "message": incident["message"],
            "proposal": incident["proposal"],
        }

    return app


app = create_app()
