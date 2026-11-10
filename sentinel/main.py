from __future__ import annotations

import html
import hmac
import logging
import secrets
import uuid
from contextlib import asynccontextmanager
from typing import Annotated, Any
from urllib.parse import parse_qs

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse

from sentinel.analysis import fingerprint, sanitize_url, suggest_fix
from sentinel.config import Settings
from sentinel.database import Database
from sentinel.models import ApprovalDecision, ApprovalToken, ErrorReport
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
        )
    }


def create_app(settings: Settings | None = None, database: Database | None = None) -> FastAPI:
    config = settings or Settings.from_env()
    db = database or Database(config.database_path)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        config.validate()
        config.prepare_database_directory()
        db.initialize()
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

    def ingest_auth(key: Annotated[str | None, Header(alias="X-Ingest-Key")] = None) -> None:
        require_key(key, config.ingest_api_key, "ingest key")

    def admin_auth(key: Annotated[str | None, Header(alias="X-Admin-Key")] = None) -> None:
        require_key(key, config.admin_api_key, "admin key")

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/errors", status_code=202, dependencies=[Depends(ingest_auth)])
    def report_error(report: ErrorReport) -> dict[str, Any]:
        clean_url = sanitize_url(report.url)
        incident, is_new, token, should_notify = db.record(
            incident_id=str(uuid.uuid4()),
            incident_fingerprint=fingerprint(report.kind, report.message, report.stack),
            kind=report.kind,
            message=report.message.strip(),
            stack=report.stack,
            url=clean_url,
            environment=report.environment,
            release=report.release,
            proposal=suggest_fix(report.kind, report.message, report.stack),
            alert_enabled=bool(config.alert_email),
            alert_repeat_interval_seconds=config.alert_repeat_interval_seconds,
        )
        if should_notify:
            notification_status = notify_new_incident(config, incident, token)
            db.set_notification_status(incident["id"], notification_status)
            incident = db.get(incident["id"])
            if incident is None:
                raise RuntimeError("Incident disappeared while updating notification status")
            if notification_status == "failed":
                logger.error("Incident %s was stored but its email notification failed", incident["id"])
        return {"incident": public_incident(incident), "created": is_new}

    @app.get("/v1/errors", dependencies=[Depends(admin_auth)])
    def list_errors(limit: Annotated[int, Query(ge=1, le=100)] = 50) -> dict[str, Any]:
        incidents = db.list(limit)
        return {"incidents": [public_incident(item) for item in incidents]}

    @app.get("/v1/errors/{incident_id}", dependencies=[Depends(admin_auth)])
    def get_error(incident_id: str) -> dict[str, Any]:
        incident = db.get(incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return {"incident": public_incident(incident)}

    @app.post("/v1/errors/{incident_id}/approval", dependencies=[Depends(admin_auth)])
    def admin_decide(incident_id: str, decision: ApprovalDecision) -> dict[str, str]:
        result = db.decide_as_admin(incident_id, decision.decision)
        if result != "ok":
            raise HTTPException(status_code=404, detail="Incident not found or already decided")
        return {"incident_id": incident_id, "approval_status": f"{decision.decision}d"}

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
      "No code will be changed by this service."].forEach(function (text) {{
      var paragraph = document.createElement("p");
      paragraph.textContent = text;
      panel.appendChild(paragraph);
    }});
    var form = document.createElement("form");
    form.method = "post";
    form.action = "/approve/{safe_id}";
    var hidden = document.createElement("input");
    hidden.type = "hidden";
    hidden.name = "token";
    hidden.value = token;
    form.appendChild(hidden);
    ["approve", "reject"].forEach(function (decision) {{
      var button = document.createElement("button");
      button.name = "decision";
      button.value = decision;
      button.textContent = decision === "approve" ? "Approve" : "Reject";
      form.appendChild(button);
    }});
    panel.appendChild(form);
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

    @app.post("/approve/{incident_id}", response_class=HTMLResponse)
    async def approve_from_email(incident_id: str, request: Request):
        content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/x-www-form-urlencoded":
            raise HTTPException(status_code=415, detail="Expected URL-encoded form data")
        try:
            fields = parse_qs(
                (await request.body()).decode("ascii"),
                strict_parsing=True,
                max_num_fields=2,
            )
        except (UnicodeDecodeError, ValueError):
            raise HTTPException(status_code=422, detail="Invalid approval form") from None
        token_values = fields.get("token", [])
        decision_values = fields.get("decision", [])
        token = token_values[0] if len(token_values) == 1 else ""
        decision = decision_values[0] if len(decision_values) == 1 else ""
        if decision not in {"approve", "reject"} or not 20 <= len(token) <= 128:
            raise HTTPException(status_code=422, detail="Invalid approval decision")
        result = db.decide_with_token(incident_id, token, decision)
        if result == "invalid":
            raise HTTPException(status_code=404, detail="Approval link is invalid")
        if result == "expired":
            raise HTTPException(status_code=410, detail="Approval link has expired")
        if result == "already_decided":
            raise HTTPException(status_code=410, detail="This proposal has already been decided")
        return HTMLResponse(
            f"<h1>Proposal {decision}d</h1><p>Your decision has been recorded. "
            "This service did not modify any code.</p>",
            headers={"Cache-Control": "no-store"},
        )

    return app


app = create_app()
