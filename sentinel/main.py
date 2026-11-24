from __future__ import annotations

import base64
import hashlib
import html
import hmac
import json
import logging
import math
import secrets
import sqlite3
import time
import uuid
from concurrent.futures import TimeoutError as FutureTimeoutError
from contextlib import asynccontextmanager
from dataclasses import replace
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from sentinel.analysis import fingerprint, sanitize_url, scrub_sensitive_text, suggest_fix
from sentinel.ai_triage import OllamaTriageWorker
from sentinel.config import Settings
from sentinel.database import Database
from sentinel.models import (
    ApprovalDecision,
    ApprovalToken,
    BeaconErrorReport,
    ErrorReport,
    IncidentStatusUpdate,
    UserCreate,
)
from sentinel.notifications import notify_new_incident
from sentinel.ratelimit import TokenBucketRateLimiter
from sentinel.sourcemaps import (
    normalize_generated_file,
    resolve_stack,
    validate_source_map,
)

logger = logging.getLogger("sentinel")
MAX_REQUEST_BYTES = 64 * 1024
MAX_SOURCEMAP_BYTES = 5 * 1024 * 1024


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
            is_source_map = (
                scope["method"] == "POST"
                and scope["path"].startswith("/api/releases/")
                and scope["path"].endswith("/sourcemaps")
            )
            max_bytes = MAX_SOURCEMAP_BYTES if is_source_map else self.max_bytes
            if len(body) > max_bytes:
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


class IngestionGuardrailsMiddleware:
    def __init__(self, app, rate_limiter: TokenBucketRateLimiter, allowed_origins: tuple[str, ...]):
        self.app = app
        self.rate_limiter = rate_limiter
        self.allowed_origins = allowed_origins

    async def __call__(self, scope, receive, send):
        if (
            scope["type"] == "http"
            and scope["method"] == "POST"
            and scope["path"] in {"/v1/errors", "/v1/errors/beacon"}
        ):
            headers = {key.lower(): value for key, value in scope.get("headers", [])}
            origin = headers.get(b"origin", b"").decode("latin-1")
            if not origin or origin not in self.allowed_origins:
                response = JSONResponse({"detail": "Origin is not allowed"}, status_code=403)
                await response(scope, receive, send)
                return

            client = scope.get("client")
            client_ip = client[0] if client else "unknown"
            retry_after = self.rate_limiter.consume(
                [(f"ip:{client_ip}", 120, 2.0)]
            )
            if retry_after is not None:
                response = JSONResponse(
                    {"detail": "Ingestion rate limit exceeded"},
                    status_code=429,
                    headers={"Retry-After": str(max(1, math.ceil(retry_after)))},
                )
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


def public_incident(incident: dict[str, Any]) -> dict[str, Any]:
    incident_data = {
        key: value
        for key, value in incident.items()
        if key in (
            "id", "kind", "message", "stack", "url", "environment", "release",
            "first_seen_release", "last_seen_release", "request_metadata",
            "proposal", "first_seen", "last_seen", "occurrences",
            "approval_status", "notification_status", "notifications_sent",
            "status", "occurrences_since_last_alert", "last_alert_occurrences",
            "backoff_count", "alert_count", "is_regression",
            "root_cause_hint", "suggested_fix",
        )
    }
    incident_data["breadcrumbs"] = json.loads(incident.get("breadcrumbs") or "[]")
    try:
        incident_data["request_metadata"] = json.loads(
            incident.get("request_metadata") or "{}"
        )
    except json.JSONDecodeError:
        incident_data["request_metadata"] = {}
    return incident_data


_SENSITIVE_HEADER_PARTS = (
    "password",
    "token",
    "authorization",
    "cookie",
    "secret",
    "api-key",
    "apikey",
)


def scrub_request_metadata(metadata: dict[str, Any] | None) -> str:
    if metadata is None:
        return "{}"
    headers = {
        name: scrub_sensitive_text(value) or ""
        for name, value in metadata["headers"].items()
        if not any(part in name.casefold() for part in _SENSITIVE_HEADER_PARTS)
    }
    return json.dumps(
        {
            "method": metadata["method"][:16],
            "route": (scrub_sensitive_text(metadata["route"]) or "")[:2048],
            "status_code": metadata["status_code"],
            "headers": headers,
        },
        separators=(",", ":"),
    )


def sparkline_svg(values: list[int]) -> str:
    maximum = max(values, default=0) or 1
    points = " ".join(
        f"{index * 100 / max(len(values) - 1, 1):.1f},"
        f"{22 - (value / maximum) * 20:.1f}"
        for index, value in enumerate(values)
    )
    return (
        '<svg class="sparkline" viewBox="0 0 100 24" role="img" '
        f'aria-label="Occurrences per hour for the last 24 hours"><polyline '
        f'points="{points}" /></svg>'
    )


def create_app(settings: Settings | None = None, database: Database | None = None) -> FastAPI:
    config = settings or Settings.from_env()
    db = database or Database(config.database_path)
    triage_worker = OllamaTriageWorker(db, config.ai_triage_model)
    dashboard_csrf_secret = secrets.token_bytes(32)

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
        db.prune(config.retention_days)
        try:
            yield
        finally:
            triage_worker.shutdown()

    app = FastAPI(
        title="Runtime Error Sentinel",
        version="0.1.0",
        description="Collect and triage runtime errors with explicit approval before remediation.",
        lifespan=lifespan,
    )
    app.state.database = db
    ingest_rate_limiter = TokenBucketRateLimiter()
    app.state.ingest_rate_limiter = ingest_rate_limiter
    if config.allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(config.allowed_origins),
            allow_methods=["GET", "POST"],
            allow_headers=["Content-Type", "X-Sentinel-Key", "X-Admin-Key"],
        )

    app.add_middleware(RequestSizeLimitMiddleware, max_bytes=MAX_REQUEST_BYTES)
    app.add_middleware(
        IngestionGuardrailsMiddleware,
        rate_limiter=ingest_rate_limiter,
        allowed_origins=config.allowed_origins,
    )

    def require_key(provided: str | None, expected: str, header_name: str) -> None:
        if not expected:
            raise HTTPException(status_code=503, detail="Service credentials are not configured")
        if provided is None or not hmac.compare_digest(
            provided.encode("utf-8"), expected.encode("utf-8")
        ):
            raise HTTPException(status_code=401, detail=f"Invalid {header_name}")

    def ingest_auth(
        key: Annotated[str | None, Header(alias="X-Sentinel-Key")] = None,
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

    def dashboard_auth(
        credentials: HTTPBasicCredentials | None = Depends(HTTPBasic(auto_error=False)),
    ) -> dict[str, Any]:
        user = (
            db.get_user_by_key(credentials.password, "admin")
            if credentials and credentials.password
            else None
        )
        if user is None:
            raise HTTPException(
                status_code=401,
                detail="Enter an owner admin key to access the dashboard",
                headers={"WWW-Authenticate": "Basic"},
            )
        return user

    def create_dashboard_csrf_token(user_id: str) -> str:
        payload = json.dumps(
            {"user_id": user_id, "expires": int(time.time()) + 900},
            separators=(",", ":"),
        ).encode("utf-8")
        encoded = base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")
        signature = hmac.new(
            dashboard_csrf_secret, encoded.encode("ascii"), hashlib.sha256
        ).hexdigest()
        return f"{encoded}.{signature}"

    def dashboard_csrf_is_valid(user_id: str, token: str | None) -> bool:
        if not token or "." not in token:
            return False
        encoded, signature = token.rsplit(".", 1)
        expected = hmac.new(
            dashboard_csrf_secret, encoded.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(signature, expected):
            return False
        try:
            payload = json.loads(
                base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
            )
            return (
                payload["user_id"] == user_id
                and int(payload["expires"]) >= int(time.time())
            )
        except (ValueError, KeyError, TypeError):
            return False

    def dashboard_html(content: str) -> HTMLResponse:
        nonce = secrets.token_urlsafe(18)
        content = content.replace("<script>", f'<script nonce="{nonce}">')
        return HTMLResponse(
            content,
            headers={
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": (
                    "default-src 'none'; style-src 'unsafe-inline'; "
                    f"script-src 'nonce-{nonce}'; form-action 'self'; "
                    "base-uri 'none'; frame-ancestors 'none'"
                ),
            },
        )

    def dashboard_page(title: str, user: dict[str, Any], content: str) -> str:
        safe_title = html.escape(title)
        safe_name = html.escape(user["display_name"])
        csrf = html.escape(create_dashboard_csrf_token(user["id"]), quote=True)
        return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf-token" content="{csrf}">
<title>{safe_title} - Runtime Error Sentinel</title>
<style>
:root{{color-scheme:light dark;font:16px/1.5 system-ui,sans-serif;--accent:#5b8def}}
body{{max-width:1100px;margin:2rem auto;padding:0 1rem}}
a{{color:var(--accent)}}header,.toolbar,.incident-head,.actions{{display:flex;gap:1rem;align-items:center;justify-content:space-between;flex-wrap:wrap}}
.card{{border:1px solid #8886;border-radius:12px;padding:1rem;margin:1rem 0}}
.muted{{opacity:.72}}.badge{{border:1px solid #8888;border-radius:1rem;padding:.1rem .6rem}}
.sparkline{{width:120px;height:30px;overflow:visible}}.sparkline polyline{{fill:none;stroke:var(--accent);stroke-width:2}}
pre{{overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;background:#8881;padding:1rem;border-radius:8px}}
button,select{{font:inherit;padding:.45rem .7rem;border-radius:6px}}button{{cursor:pointer}}
.breadcrumbs li{{margin:.4rem 0}}.error{{color:#e66}}
</style></head><body>
<header><div><h1>{safe_title}</h1><p class="muted">Signed in as {safe_name} · <a href="/dashboard">Issue feed</a></p></div></header>
{content}
<script>
document.querySelectorAll("[data-status]").forEach(function(button){{
  button.addEventListener("click", async function(){{
    button.disabled = true;
    try {{
      var response = await fetch("/dashboard/incidents/" +
        encodeURIComponent(button.dataset.incidentId) + "/status", {{
          method: "POST",
          headers: {{
            "Content-Type": "application/json",
            "X-Dashboard-Action": "1",
            "X-CSRF-Token": document.querySelector('meta[name="csrf-token"]').content
          }},
          body: JSON.stringify({{status: button.dataset.status}})
        }});
      if (!response.ok) throw new Error("Status update failed (" + response.status + ")");
      location.reload();
    }} catch (error) {{
      var message = document.getElementById("action-error");
      if (message) message.textContent = error.message;
      button.disabled = false;
    }}
  }});
}});
</script></body></html>"""

    def validate_ingest_origin(request: Request) -> None:
        origin = request.headers.get("origin")
        if not origin or origin not in config.allowed_origins:
            raise HTTPException(status_code=403, detail="Origin is not allowed")

    def ingest_report(
        report: ErrorReport,
        user: dict[str, Any],
    ) -> dict[str, Any]:
        kind = (scrub_sensitive_text(report.kind) or "").strip()
        message = (scrub_sensitive_text(report.message) or "").strip()
        stack = scrub_sensitive_text(report.stack)
        clean_url = scrub_sensitive_text(sanitize_url(report.url))
        environment = scrub_sensitive_text(report.environment)
        release = scrub_sensitive_text(report.release)
        request_metadata = scrub_request_metadata(
            report.request_metadata.model_dump() if report.request_metadata else None
        )
        if release:
            stored_maps = db.source_maps_for_release(user["id"], release)
            source_maps = {
                generated_file: validate_source_map(json.loads(content))
                for generated_file, content in stored_maps.items()
            }
            stack = resolve_stack(stack, source_maps)
        breadcrumbs = []
        for breadcrumb in report.breadcrumbs:
            clean_breadcrumb = {
                "type": breadcrumb.type,
                "message": scrub_sensitive_text(breadcrumb.message),
                "url": scrub_sensitive_text(sanitize_url(breadcrumb.url)),
                "method": scrub_sensitive_text(breadcrumb.method),
                "status": breadcrumb.status,
            }
            breadcrumbs.append({
                key: value for key, value in clean_breadcrumb.items() if value is not None
            })

        incident_fingerprint = fingerprint(
            kind, message, stack, tenant_id=user["id"]
        )
        retry_after = app.state.ingest_rate_limiter.consume(
            [(f"fingerprint:{user['id']}:{incident_fingerprint}", 100, 1 / 3)]
        )
        if retry_after is not None:
            raise HTTPException(
                status_code=429,
                detail="Ingestion rate limit exceeded",
                headers={"Retry-After": str(max(1, math.ceil(retry_after)))},
            )

        # Identical errors from different owners remain separate incidents.
        incident, is_new, token, should_notify = db.record(
            incident_id=str(uuid.uuid4()),
            incident_fingerprint=incident_fingerprint,
            kind=kind,
            message=message,
            stack=stack,
            url=clean_url,
            environment=environment,
            release=release,
            request_metadata=request_metadata,
            breadcrumbs=json.dumps(breadcrumbs, separators=(",", ":")),
            proposal=suggest_fix(kind, message, stack),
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
        triage_future = triage_worker.submit(incident) if is_new else None
        if triage_future is not None and should_notify:
            try:
                triage_future.result(timeout=config.ai_triage_alert_wait_seconds)
            except FutureTimeoutError:
                pass
            persisted_incident = db.get(incident["id"])
            if persisted_incident is not None:
                for field in ("root_cause_hint", "suggested_fix"):
                    incident[field] = persisted_incident[field]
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

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/dashboard", response_class=HTMLResponse)
    def dashboard_feed(
        request: Request,
        status: Annotated[str | None, Query()] = None,
        environment: Annotated[str | None, Query()] = None,
        user: dict[str, Any] = Depends(dashboard_auth),
    ) -> HTMLResponse:
        allowed_statuses = {"open", "regressed", "resolved", "acknowledged", "ignored"}
        if status and status not in allowed_statuses:
            raise HTTPException(status_code=400, detail="Unsupported incident status filter")
        incidents, environments = db.dashboard_incidents(
            user["id"], status=status, environment=environment
        )
        options = ['<option value="">All statuses</option>']
        for value in ("open", "regressed", "resolved", "acknowledged", "ignored"):
            selected = " selected" if status == value else ""
            options.append(
                f'<option value="{value}"{selected}>{html.escape(value.title())}</option>'
            )
        environment_options = ['<option value="">All environments</option>']
        for value in environments:
            selected = " selected" if environment == value else ""
            environment_options.append(
                f'<option value="{html.escape(value, quote=True)}"{selected}>'
                f'{html.escape(value)}</option>'
            )
        cards = []
        for incident in incidents:
            incident_id = html.escape(incident["id"], quote=True)
            kind = html.escape(incident["kind"])
            message = html.escape(incident["message"])
            incident_status = html.escape(incident["status"])
            env = html.escape(incident.get("environment") or "unspecified")
            cards.append(
                f"""<article class="card"><div class="incident-head">
<div><a href="/dashboard/incidents/{incident_id}"><strong>{kind}</strong>: {message}</a>
<p class="muted">{env} · <span class="badge">{incident_status}</span></p></div>
{sparkline_svg(incident["sparkline"])}</div>
<p>{incident["occurrences"]} total · {incident["occurrences_24h"]} in 24h ·
last seen <time>{html.escape(incident["last_seen"])}</time></p></article>"""
            )
        if not cards:
            cards.append('<p class="card muted">No incidents match these filters.</p>')
        content = f"""<form class="toolbar card" method="get" action="/dashboard">
<label>Status <select name="status">{"".join(options)}</select></label>
<label>Environment <select name="environment">{"".join(environment_options)}</select></label>
<button type="submit">Filter</button></form>
{"".join(cards)}"""
        return dashboard_html(dashboard_page("Issue feed", user, content))

    @app.get("/dashboard/incidents/{incident_id}", response_class=HTMLResponse)
    def dashboard_incident_detail(
        incident_id: str,
        user: dict[str, Any] = Depends(dashboard_auth),
    ) -> HTMLResponse:
        result = db.dashboard_detail(incident_id, user["id"])
        if result is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        incident, occurrences = result
        safe_id = html.escape(incident["id"], quote=True)
        safe_kind = html.escape(incident["kind"])
        safe_message = html.escape(incident["message"])
        metadata = [
            ("Status", incident["status"]),
            ("Environment", incident.get("environment") or "unspecified"),
            ("Release", incident.get("release") or "unspecified"),
            ("First seen release", incident.get("first_seen_release") or "unspecified"),
            ("Last seen release", incident.get("last_seen_release") or "unspecified"),
            ("Page", incident.get("url") or "unspecified"),
            ("First seen", incident["first_seen"]),
            ("Last seen", incident["last_seen"]),
            ("Occurrences", str(incident["occurrences"])),
            ("AI root-cause hint", incident.get("root_cause_hint") or "Not available"),
            ("AI suggested fix", incident.get("suggested_fix") or incident["proposal"]),
        ]
        metadata_html = "".join(
            f"<p><strong>{html.escape(label)}:</strong> {html.escape(str(value))}</p>"
            for label, value in metadata
        )
        try:
            request_metadata = json.dumps(
                json.loads(incident.get("request_metadata") or "{}"),
                indent=2,
                sort_keys=True,
            )
        except (json.JSONDecodeError, TypeError):
            request_metadata = "{}"
        try:
            breadcrumbs = json.loads(incident.get("breadcrumbs") or "[]")
        except json.JSONDecodeError:
            breadcrumbs = []
        breadcrumb_html = "".join(
            "<li><strong>" + html.escape(str(item.get("type", "event"))) + "</strong> "
            + html.escape(str(item.get("message") or item.get("method") or ""))
            + (
                " · " + html.escape(str(item["url"]))
                if item.get("url") else ""
            )
            + (
                " · HTTP " + html.escape(str(item["status"]))
                if item.get("status") is not None else ""
            )
            + "</li>"
            for item in breadcrumbs
            if isinstance(item, dict)
        )
        occurrence_html = "".join(
            f"<li><time>{html.escape(value)}</time></li>" for value in occurrences
        ) or "<li>No occurrence history available.</li>"
        buttons = ""
        if incident["status"] not in {"resolved", "ignored"}:
            buttons = f"""<div class="actions">
<button data-incident-id="{safe_id}" data-status="acknowledged">Acknowledge</button>
<button data-incident-id="{safe_id}" data-status="resolved">Resolve</button>
<button data-incident-id="{safe_id}" data-status="ignored">Ignore</button>
</div>"""
        content = f"""<p><a href="/dashboard">← Back to issue feed</a></p>
<article class="card"><h2>{safe_kind}: {safe_message}</h2>
{metadata_html}<p id="action-error" class="error" role="status"></p>{buttons}</article>
<section class="card"><h2>Stack trace</h2><pre>{html.escape(incident.get("stack") or "No stack trace supplied.")}</pre></section>
<section class="card"><h2>Request metadata</h2><pre>{html.escape(request_metadata)}</pre></section>
<section class="card"><h2>Recent breadcrumbs</h2>
<ol class="breadcrumbs">{breadcrumb_html or "<li>No breadcrumbs supplied.</li>"}</ol></section>
<section class="card"><h2>Occurrence timeline (latest 100)</h2>
<ol>{occurrence_html}</ol></section>"""
        return dashboard_html(dashboard_page("Incident detail", user, content))

    @app.post("/dashboard/incidents/{incident_id}/status")
    def dashboard_update_incident_status(
        incident_id: str,
        update: IncidentStatusUpdate,
        request: Request,
        csrf_token: Annotated[str | None, Header(alias="X-CSRF-Token")] = None,
        action_header: Annotated[str | None, Header(alias="X-Dashboard-Action")] = None,
        user: dict[str, Any] = Depends(dashboard_auth),
    ) -> dict[str, str]:
        expected_origin = (
            config.public_base_url
            or str(request.base_url).rstrip("/")
        )
        origin = request.headers.get("origin")
        fetch_site = request.headers.get("sec-fetch-site")
        if (
            action_header != "1"
            or not dashboard_csrf_is_valid(user["id"], csrf_token)
            or origin != expected_origin
            or (fetch_site and fetch_site != "same-origin")
        ):
            raise HTTPException(status_code=403, detail="Invalid dashboard action")
        if not db.update_status(incident_id, user["id"], update.status):
            raise HTTPException(status_code=404, detail="Incident not found")
        return {"incident_id": incident_id, "status": update.status}

    @app.post("/v1/errors", status_code=202)
    def report_error(
        report: ErrorReport,
        request: Request,
        user: dict[str, Any] = Depends(ingest_auth),
    ) -> dict[str, Any]:
        validate_ingest_origin(request)
        return ingest_report(report, user)

    @app.post("/v1/errors/beacon", status_code=202)
    def report_error_beacon(
        report: BeaconErrorReport,
        request: Request,
    ) -> dict[str, Any]:
        validate_ingest_origin(request)
        user = db.get_user_by_key(report.project_token, "ingest")
        if user is None:
            raise HTTPException(status_code=401, detail="Invalid project token")
        normalized_report = ErrorReport.model_validate(
            report.model_dump(exclude={"project_token"})
        )
        return ingest_report(normalized_report, user)

    @app.post("/api/releases/{release}/sourcemaps", status_code=201)
    async def upload_source_map(
        release: str,
        request: Request,
        file: Annotated[str | None, Query(max_length=2048)] = None,
        user: dict[str, Any] = Depends(admin_auth),
    ) -> dict[str, Any]:
        release = release.strip()
        if not release or len(release) > 120 or any(ord(char) < 32 for char in release):
            raise HTTPException(status_code=400, detail="Invalid release identifier")
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
            raise HTTPException(status_code=415, detail="Source maps must be uploaded as application/json")
        try:
            source_map = validate_source_map(json.loads(await request.body()))
            generated_file = normalize_generated_file(file or source_map.get("file", ""))
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        db.save_source_map(
            user_id=user["id"],
            release=release,
            generated_file=generated_file,
            content=json.dumps(source_map, separators=(",", ":")),
        )
        return {
            "release": release,
            "file": generated_file,
            "uploaded": True,
        }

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
