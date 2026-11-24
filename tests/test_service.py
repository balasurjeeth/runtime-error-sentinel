from __future__ import annotations

import hashlib
import io
import json
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from threading import Barrier, Lock

import pytest
from fastapi.testclient import TestClient

from sentinel.analysis import fingerprint, is_newer_release
from sentinel.config import Settings
from sentinel.database import Database, timestamp
from sentinel.main import create_app
from sentinel.models import UserCreate
from sentinel.notifications import (
    DeliveryAttempt,
    _send_webhook,
    _send_webhook_attempt,
    notify_new_incident,
)
from sentinel.ratelimit import TokenBucketRateLimiter


class FakeClock:
    def __init__(self):
        self.current = datetime(2026, 11, 16, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.current

    def advance(self, **delta):
        self.current += timedelta(**delta)


def make_settings(database_path, **overrides):
    settings = Settings(
        ingest_api_key="ingest-test-key-for-unit-tests-only-32",
        admin_api_key="admin-test-key-for-unit-tests-only-32",
        database_path=str(database_path),
        allowed_origins=("https://app.example.test",),
        public_base_url=None,
        alert_email=None,
        smtp_host=None,
        smtp_port=587,
        smtp_username=None,
        smtp_password=None,
        smtp_from=None,
        smtp_use_ssl=False,
        alert_repeat_interval_seconds=0,
        alert_backoff_multiplier=1.0,
        slack_webhook_url=None,
        discord_webhook_url=None,
        telegram_bot_token=None,
        telegram_chat_id=None,
        generic_webhook_url=None,
        velocity_alert_threshold=50,
        velocity_alert_window_seconds=60,
        retention_days=30,
        ai_triage_model=None,
        ai_triage_alert_wait_seconds=2.0,
    )
    return replace(settings, **overrides)


@pytest.fixture
def client(tmp_path):
    settings = make_settings(tmp_path / "incidents.db")
    with TestClient(create_app(settings, Database(settings.database_path))) as test_client:
        yield test_client


def report(
    client,
    message="TypeError: Cannot read properties of undefined",
    release=None,
    stack="at render (https://app.test/app.js:1:2)",
):
    return client.post(
        "/v1/errors",
        headers={
            "X-Sentinel-Key": "ingest-test-key-for-unit-tests-only-32",
            "Origin": "https://app.example.test",
        },
        json={
            "kind": "browser.error",
            "message": message,
            "stack": stack,
            "url": "https://app.test/items?session=private#details",
            "release": release,
        },
    )


def test_ingestion_deduplicates_and_removes_url_query_and_fragment(client):
    first = report(client)
    second = report(client)
    assert first.status_code == 202
    assert second.status_code == 202
    first_incident = first.json()["incident"]
    repeated = second.json()["incident"]
    assert first.json()["created"] is True
    assert second.json()["created"] is False
    assert first_incident["id"] == repeated["id"]
    assert repeated["occurrences"] == 2
    assert first_incident["url"] == "https://app.test/items"
    assert first_incident["approval_status"] == "pending"
    assert first_incident["notification_status"] == "disabled"


def test_ingestion_persists_release_environment_and_scrubs_request_headers(client):
    response = client.post(
        "/v1/errors",
        headers={
            "X-Sentinel-Key": "ingest-test-key-for-unit-tests-only-32",
            "Origin": "https://app.example.test",
        },
        json={
            "kind": "python.exception",
            "message": "database unavailable",
            "environment": "staging",
            "release": "v1.2.0",
            "request_metadata": {
                "method": "POST",
                "route": "/checkout/{order_id}",
                "status_code": 500,
                "headers": {
                    "Accept": "application/json",
                    "Authorization": "Bearer private",
                    "X-Api-Key": "private",
                },
            },
        },
    )
    assert response.status_code == 202, response.text
    incident = response.json()["incident"]
    assert incident["environment"] == "staging"
    assert incident["release"] == "v1.2.0"
    assert incident["request_metadata"] == {
        "method": "POST",
        "route": "/checkout/{order_id}",
        "status_code": 500,
        "headers": {"Accept": "application/json"},
    }


def test_ingestion_requires_project_token_and_allowlisted_origin(client):
    payload = {"kind": "browser.error", "message": "blocked report"}
    assert client.post(
        "/v1/errors",
        headers={"Origin": "https://app.example.test"},
        json=payload,
    ).status_code == 401
    assert client.post(
        "/v1/errors",
        headers={"X-Sentinel-Key": "ingest-test-key-for-unit-tests-only-32"},
        json=payload,
    ).status_code == 403
    assert client.post(
        "/v1/errors",
        headers={
            "X-Sentinel-Key": "ingest-test-key-for-unit-tests-only-32",
            "Origin": "https://attacker.example",
        },
        json=payload,
    ).status_code == 403


def test_source_map_upload_resolves_stack_before_fingerprinting(client):
    source_map = {
        "version": 3,
        "file": "bundle.min.js",
        "sources": ["src/components/Checkout.jsx"],
        "names": ["Checkout.render"],
        "mappings": "AAAAA",
    }
    upload_path = "/api/releases/web-1.2.0/sourcemaps"
    assert client.post(
        upload_path,
        json=source_map,
    ).status_code == 401
    upload = client.post(
        upload_path,
        headers={"X-Admin-Key": "admin-test-key-for-unit-tests-only-32"},
        json=source_map,
    )
    assert upload.status_code == 201, upload.text
    assert upload.json() == {
        "release": "web-1.2.0",
        "file": "bundle.min.js",
        "uploaded": True,
    }

    first = report(
        client,
        release="web-1.2.0",
        stack="TypeError: failed\n    at minified (https://app.test/assets/bundle.min.js:1:1)",
    ).json()["incident"]
    repeated = report(
        client,
        release="web-1.2.0",
        stack="TypeError: failed\n    at minified (bundle.min.js:1:7)",
    ).json()["incident"]
    assert first["id"] == repeated["id"]
    assert repeated["occurrences"] == 2
    assert "Checkout.render (src/components/Checkout.jsx:1:1)" in repeated["stack"]
    assert repeated["first_seen_release"] == "web-1.2.0"
    assert repeated["last_seen_release"] == "web-1.2.0"


def test_source_map_upload_rejects_invalid_map_and_unsafe_filename(client):
    headers = {"X-Admin-Key": "admin-test-key-for-unit-tests-only-32"}
    assert client.post(
        "/api/releases/v1.0/sourcemaps",
        headers=headers,
        json={"version": 2, "file": "bundle.js", "sources": [], "mappings": ""},
    ).status_code == 422
    assert client.post(
        "/api/releases/v1.0/sourcemaps?file=..%2Fprivate.js",
        headers=headers,
        json={"version": 3, "file": "bundle.js", "sources": [], "mappings": ""},
    ).status_code == 422


def test_source_maps_are_isolated_between_tenants(client):
    source_map = {
        "version": 3,
        "file": "bundle.min.js",
        "sources": ["private/owner-source.js"],
        "names": ["Owner.render"],
        "mappings": "AAAAA",
    }
    assert client.post(
        "/api/releases/v1.0/sourcemaps",
        headers={"X-Admin-Key": "admin-test-key-for-unit-tests-only-32"},
        json=source_map,
    ).status_code == 201
    tenant = client.app.state.database.create_user(
        display_name="Another owner",
        email=None,
        alert_repeat_interval_seconds=0,
        alert_backoff_multiplier=2.0,
        slack_webhook_url=None,
        discord_webhook_url=None,
    )
    response = client.post(
        "/v1/errors",
        headers={
            "X-Sentinel-Key": tenant["ingest_api_key"],
            "Origin": "https://app.example.test",
        },
        json={
            "kind": "browser.error",
            "message": "tenant-owned failure",
            "stack": "at minified (bundle.min.js:1:1)",
            "release": "v1.0",
        },
    )
    assert response.status_code == 202
    assert "private/owner-source.js" not in response.json()["incident"]["stack"]


def test_source_map_upload_has_its_own_bounded_body_limit(client):
    source_map = {
        "version": 3,
        "file": "large.js",
        "sources": ["source.js"],
        "sourcesContent": ["x" * (70 * 1024)],
        "names": [],
        "mappings": "",
    }
    response = client.post(
        "/api/releases/v1.0/sourcemaps",
        headers={"X-Admin-Key": "admin-test-key-for-unit-tests-only-32"},
        json=source_map,
    )
    assert response.status_code == 201, response.text


def test_sensitive_diagnostic_values_are_scrubbed_before_storage(client):
    response = client.post(
        "/v1/errors",
        headers={
            "X-Sentinel-Key": "ingest-test-key-for-unit-tests-only-32",
            "Origin": "https://app.example.test",
            "Authorization": "Bearer request-header-secret",
            "Cookie": "session=request-cookie-secret",
        },
        json={
            "kind": "browser.error",
            "message": "failed password=message-secret",
            "stack": (
                "at run (app.js:1:2)\n"
                "locals={'password': 'local-secret', "
                "'Authorization': 'Bearer local-header-secret'}"
            ),
            "breadcrumbs": [
                {"type": "console.warn", "message": "token=breadcrumb-secret"},
                {
                    "type": "fetch",
                    "url": "https://api.example.test/items?token=url-secret",
                    "method": "GET",
                    "status": 503,
                },
            ],
        },
    )
    assert response.status_code == 202
    incident = response.json()["incident"]
    stored = json.dumps(incident)
    for secret in (
        "message-secret",
        "local-secret",
        "local-header-secret",
        "breadcrumb-secret",
        "url-secret",
        "request-header-secret",
        "request-cookie-secret",
    ):
        assert secret not in stored
    assert "[REDACTED]" in incident["message"]
    assert "[REDACTED]" in incident["stack"]
    assert len(incident["breadcrumbs"]) == 2
    assert incident["breadcrumbs"][1]["url"] == "https://api.example.test/items"
    with client.app.state.database.connect() as connection:
        stored = connection.execute(
            "SELECT kind, message, stack, url, breadcrumbs FROM incidents WHERE id = ?",
            (incident["id"],),
        ).fetchone()
    assert all(
        secret not in json.dumps(dict(stored))
        for secret in (
            "message-secret",
            "local-secret",
            "local-header-secret",
            "breadcrumb-secret",
            "url-secret",
            "request-header-secret",
            "request-cookie-secret",
        )
    )


def test_fingerprint_token_bucket_returns_retry_after(client):
    response = None
    for _ in range(100):
        response = report(client, message="rate-limited error")
        assert response.status_code == 202
    limited = report(client, message="rate-limited error")
    assert limited.status_code == 429
    assert 1 <= int(limited.headers["retry-after"]) <= 3


def test_fifty_concurrent_duplicate_reports_increment_once_and_alert_once(tmp_path, monkeypatch):
    settings = make_settings(
        tmp_path / "concurrent-50.db",
        alert_email="alerts@example.test",
        smtp_host="smtp.example.test",
        smtp_from="sentinel@example.test",
    )
    sent = []
    sent_lock = Lock()

    def fake_notify(config, incident, token, **kwargs):
        with sent_lock:
            sent.append(incident["id"])
        return "sent"

    monkeypatch.setattr("sentinel.main.notify_new_incident", fake_notify)
    database = Database(settings.database_path)
    with TestClient(create_app(settings, database)) as test_client:
        barrier = Barrier(50)

        def send_report(_):
            barrier.wait(timeout=10)
            return report(test_client, message="same concurrent failure")

        with ThreadPoolExecutor(max_workers=50) as executor:
            responses = list(executor.map(send_report, range(50)))

        assert all(response.status_code == 202 for response in responses)
        incident_ids = {response.json()["incident"]["id"] for response in responses}
        assert len(incident_ids) == 1
        incident = database.get(incident_ids.pop())
        assert incident["occurrences"] == 50
        assert len(sent) == 1


def test_ip_token_bucket_limits_requests_before_authentication(client):
    headers = {"Origin": "https://app.example.test"}
    limited = None
    for _ in range(140):
        response = client.post(
            "/v1/errors",
            headers=headers,
            json={"kind": "browser.error", "message": "missing project token"},
        )
        if response.status_code == 429:
            limited = response
            break
        assert response.status_code == 401
    assert limited is not None
    assert int(limited.headers["retry-after"]) >= 1


def test_token_bucket_refills_without_sleeping():
    current_time = [100.0]
    limiter = TokenBucketRateLimiter(now_fn=lambda: current_time[0])
    limit = [("client", 2, 1.0)]
    assert limiter.consume(limit) is None
    assert limiter.consume(limit) is None
    assert limiter.consume(limit) == 1.0
    current_time[0] += 1
    assert limiter.consume(limit) is None


def test_beacon_endpoint_authenticates_body_token_and_origin(client):
    response = client.post(
        "/v1/errors/beacon",
        headers={"Origin": "https://app.example.test"},
        json={
            "project_token": "ingest-test-key-for-unit-tests-only-32",
            "kind": "browser.error",
            "message": "delivered by beacon",
        },
    )
    assert response.status_code == 202
    assert response.json()["incident"]["message"] == "delivered by beacon"


def test_optional_ollama_triage_is_persisted_and_included_in_initial_alert(
    tmp_path, monkeypatch
):
    settings = make_settings(
        tmp_path / "ai-triage.db",
        alert_email="alerts@example.test",
        smtp_host="smtp.example.test",
        smtp_from="sentinel@example.test",
        ai_triage_model="qwen2.5:3b",
    )
    observed_alerts = []
    requests = []

    def fake_urlopen(request, timeout):
        requests.append((json.loads(request.data), timeout, request.full_url))
        response_body = json.dumps({
            "response": json.dumps({
                "root_cause_hint": "The missing value is read before initialization.",
                "suggested_fix": "Guard the property access after the async load completes.",
            })
        }).encode()
        return io.BytesIO(response_body)

    def fake_notify(config, incident, token, **kwargs):
        observed_alerts.append(incident)
        return "sent"

    monkeypatch.setattr("sentinel.ai_triage.urlopen", fake_urlopen)
    monkeypatch.setattr("sentinel.main.notify_new_incident", fake_notify)
    database = Database(settings.database_path)
    with TestClient(create_app(settings, database)) as test_client:
        response = report(
            test_client,
            message="TypeError: Cannot read properties of undefined",
        )
        repeated = report(
            test_client,
            message="TypeError: Cannot read properties of undefined",
        )

    incident_id = response.json()["incident"]["id"]
    stored = database.get(incident_id)
    assert len(requests) == 1
    assert requests[0][0]["model"] == "qwen2.5:3b"
    assert requests[0][0]["stream"] is False
    assert requests[0][1:] == (5, "http://127.0.0.1:11434/api/generate")
    assert "TypeError" in requests[0][0]["prompt"]
    assert stored["root_cause_hint"] == (
        "The missing value is read before initialization."
    )
    assert stored["suggested_fix"] == (
        "Guard the property access after the async load completes."
    )
    assert observed_alerts[0]["root_cause_hint"] == stored["root_cause_hint"]
    assert observed_alerts[0]["suggested_fix"] == stored["suggested_fix"]
    assert repeated.status_code == 202
    assert len(requests) == 1


def test_fingerprint_ignores_volatile_urls_uuids_and_timestamps():
    first = fingerprint(
        "browser.error",
        "Failed https://cdn.example/app.a1b2c3d4.js?v=123 "
        "for 550e8400-e29b-41d4-a716-446655440000 at 2026-11-15T19:49:00.813Z",
        "at render (https://cdn.example/app.a1b2c3d4.js?v=abc:12:34)",
    )
    second = fingerprint(
        "browser.error",
        "Failed https://cdn.example/app.fedcba98.js?v=456 "
        "for 6ba7b810-9dad-41d1-80b4-00c04fd430c8 at 2026-11-16T08:01:02Z",
        "at render (https://cdn.example/app.fedcba98.js?cache=xyz:12:34)",
    )
    assert first == second
    assert fingerprint("server.exception", "event at 1794772140", None) == fingerprint(
        "server.exception", "event at 1794864062", None
    )


def test_fingerprint_normalizes_dynamic_digits_addresses_and_uses_three_frames():
    first = fingerprint(
        "server.exception",
        "Failed to fetch user 4912 at 0x7ffeefbff5c0",
        "frame one 11\nframe two 22\nframe three 33\nframe four 44",
    )
    second = fingerprint(
        "server.exception",
        "Failed to fetch user 8831 at 0x7ffeed001234",
        "frame one 99\nframe two 88\nframe three 77\nframe four 66",
    )
    assert first == second
    assert fingerprint(
        "server.exception",
        "Failed to fetch user 8831",
        "frame one 99\nframe two 88\nDIFFERENT frame three 77",
    ) != first


def test_release_comparison_only_accepts_newer_version_numbers():
    assert is_newer_release("web-1.2.0", "web-1.2.1")
    assert is_newer_release("v1.9", "v2.0")
    assert not is_newer_release("v1.2", "v1.2.0")
    assert not is_newer_release("release-a", "release-b")
    assert not is_newer_release("v2.0", "v1.9")


def test_reminder_interval_doubles_with_stable_jitter_and_24_hour_cap():
    first = Database._reminder_interval("fingerprint", 0, 300, 2.0)
    second = Database._reminder_interval("fingerprint", 1, 300, 2.0)
    capped = Database._reminder_interval("fingerprint", 10, 300, 10.0)
    assert 270 <= first <= 330
    assert 540 <= second <= 660
    assert first == Database._reminder_interval("fingerprint", 0, 300, 2.0)
    assert capped <= 86_400


def test_reports_with_volatile_identifiers_share_an_incident(client):
    headers = {
        "X-Sentinel-Key": "ingest-test-key-for-unit-tests-only-32",
        "Origin": "https://app.example.test",
    }
    reports = [
        {
            "kind": "browser.error",
            "message": "Failed for 550e8400-e29b-41d4-a716-446655440000 at 2026-11-15T19:49:00Z",
            "stack": "at render (https://cdn.example/app.a1b2c3d4.js?v=123:12:34)",
        },
        {
            "kind": "browser.error",
            "message": "Failed for 6ba7b810-9dad-41d1-80b4-00c04fd430c8 at 2026-11-16T08:01:02Z",
            "stack": "at render (https://cdn.example/app.fedcba98.js?cache=456:12:34)",
        },
    ]
    first = client.post("/v1/errors", headers=headers, json=reports[0])
    second = client.post("/v1/errors", headers=headers, json=reports[1])
    assert first.status_code == second.status_code == 202
    assert first.json()["created"] is True
    assert second.json()["created"] is False
    assert first.json()["incident"]["id"] == second.json()["incident"]["id"]
    assert second.json()["incident"]["occurrences"] == 2


def test_ingestion_key_cannot_read_or_approve_incidents(client):
    incident_id = report(client).json()["incident"]["id"]
    assert client.get(
        "/v1/errors",
        headers={"X-Admin-Key": "ingest-test-key-for-unit-tests-only-32"},
    ).status_code == 401
    assert client.post(
        f"/v1/errors/{incident_id}/approval",
        headers={"X-Admin-Key": "ingest-test-key-for-unit-tests-only-32"},
        json={"decision": "approve"},
    ).status_code == 401


def test_admin_approval_is_explicit_and_single_use(client):
    incident_id = report(client).json()["incident"]["id"]
    response = client.post(
        f"/v1/errors/{incident_id}/approval",
        headers={"X-Admin-Key": "admin-test-key-for-unit-tests-only-32"},
        json={"decision": "approve"},
    )
    assert response.status_code == 200
    assert response.json()["approval_status"] == "approved"
    assert client.post(
        f"/v1/errors/{incident_id}/approval",
        headers={"X-Admin-Key": "admin-test-key-for-unit-tests-only-32"},
        json={"decision": "reject"},
    ).status_code == 404


def test_dashboard_requires_owner_admin_key_and_filters_incidents(client):
    response = client.post(
        "/v1/errors",
        headers={
            "X-Sentinel-Key": "ingest-test-key-for-unit-tests-only-32",
            "Origin": "https://app.example.test",
        },
        json={
            "kind": "browser.error",
            "message": "production crash",
            "environment": "production",
            "stack": "at render (app.js:1:2)",
            "breadcrumbs": [{"type": "click", "message": "button"}],
        },
    )
    incident_id = response.json()["incident"]["id"]
    unauthorized = client.get("/dashboard")
    assert unauthorized.status_code == 401, unauthorized.text

    dashboard = client.get(
        "/dashboard?status=open&environment=production",
        auth=("owner", "admin-test-key-for-unit-tests-only-32"),
    )
    assert dashboard.status_code == 200
    assert f"/dashboard/incidents/{incident_id}" in dashboard.text
    assert "Occurrences per hour for the last 24 hours" in dashboard.text
    assert "production crash" in dashboard.text
    incidents, _ = client.app.state.database.dashboard_incidents(
        "default", status="open", environment="production"
    )
    assert incidents[0]["occurrences_24h"] == 1
    assert sum(incidents[0]["sparkline"]) == 1
    assert client.get(
        "/dashboard?status=open&environment=development",
        auth=("owner", "admin-test-key-for-unit-tests-only-32"),
    ).text.find(incident_id) == -1
    assert client.get(
        "/dashboard?status=invalid",
        auth=("owner", "admin-test-key-for-unit-tests-only-32"),
    ).status_code == 400


def test_dashboard_detail_escapes_payload_and_status_action_is_csrf_protected(client):
    response = client.post(
        "/v1/errors",
        headers={
            "X-Sentinel-Key": "ingest-test-key-for-unit-tests-only-32",
            "Origin": "https://app.example.test",
        },
        json={
            "kind": "browser.error",
            "message": "<script>alert(1)</script>",
            "stack": "<img src=x onerror=alert(1)>",
            "breadcrumbs": [{"type": "console.warn", "message": "<svg onload=alert(1)>"}],
        },
    )
    incident_id = response.json()["incident"]["id"]
    auth = ("owner", "admin-test-key-for-unit-tests-only-32")
    detail = client.get(f"/dashboard/incidents/{incident_id}", auth=auth)
    assert detail.status_code == 200
    csp = detail.headers["content-security-policy"]
    assert "script-src 'nonce-" in csp
    assert "script-src 'unsafe-inline'" not in csp
    assert re.search(r'<script nonce="[^"]+">', detail.text)
    assert "<script>alert(1)</script>" not in detail.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in detail.text
    assert "&lt;img src=x onerror=alert(1)&gt;" in detail.text
    csrf_token = re.search(
        r'<meta name="csrf-token" content="([^"]+)"', detail.text
    ).group(1)
    path = f"/dashboard/incidents/{incident_id}/status"
    assert client.post(
        path,
        auth=auth,
        json={"status": "resolved"},
    ).status_code == 403
    updated = client.post(
        path,
        auth=auth,
        headers={
            "Origin": "http://testserver",
            "Sec-Fetch-Site": "same-origin",
            "X-Dashboard-Action": "1",
            "X-CSRF-Token": csrf_token,
        },
        json={"status": "acknowledged"},
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "acknowledged"


def test_email_link_is_read_only_and_owner_key_is_required_to_approve(client):
    incident_id = report(client).json()["incident"]["id"]
    token = "this-is-a-long-test-approval-capability"
    database = client.app.state.database
    with database.connect() as connection:
        connection.execute(
            "UPDATE incidents SET approval_token_hash = ? WHERE id = ?",
            (hashlib.sha256(token.encode()).hexdigest(), incident_id),
        )
    page = client.get(f"/approve/{incident_id}#token={token}")
    assert page.status_code == 200
    assert client.app.state.database.get(incident_id)["approval_status"] == "pending"
    details = client.post(
        f"/approve/{incident_id}/details",
        json={"token": token},
    )
    assert details.status_code == 200
    assert details.json()["kind"] == "browser.error"
    assert "read-only" in page.text
    assert "name=\"decision\"" not in page.text
    assert client.app.state.database.get(incident_id)["approval_status"] == "pending"
    assert client.post(
        f"/approve/{incident_id}",
        data={"token": token, "decision": "approve"},
    ).status_code == 405
    approved = client.post(
        f"/v1/errors/{incident_id}/approval",
        headers={"X-Admin-Key": "admin-test-key-for-unit-tests-only-32"},
        json={"decision": "approve"},
    )
    assert approved.status_code == 200
    assert approved.json()["approval_status"] == "approved"


def test_repeat_notifications_obey_interval_and_require_new_reports(tmp_path, monkeypatch):
    clock = FakeClock()
    settings = make_settings(
        tmp_path / "reminders.db",
        alert_email="alerts@example.test",
        smtp_host="smtp.example.test",
        smtp_from="sentinel@example.test",
        alert_repeat_interval_seconds=60,
    )
    sent = []

    def fake_notify(config, incident, token, **kwargs):
        sent.append((incident["id"], incident["occurrences"], token))
        return "sent"

    monkeypatch.setattr("sentinel.main.notify_new_incident", fake_notify)
    database = Database(settings.database_path, now_fn=clock)
    with TestClient(create_app(settings, database)) as test_client:
        first = report(test_client)
        incident_id = first.json()["incident"]["id"]
        assert first.json()["incident"]["notifications_sent"] == 1
        assert report(test_client).json()["incident"]["notifications_sent"] == 1
        assert len(sent) == 1

        clock.advance(seconds=70)
        reminder = report(test_client)
        assert reminder.json()["incident"]["occurrences"] == 3
        assert reminder.json()["incident"]["notifications_sent"] == 2
        assert reminder.json()["incident"]["alert_count"] == 1
        assert reminder.json()["incident"]["last_alert_occurrences"] == 2
        assert len(sent) == 2
        assert sent[1][0] == incident_id
        assert sent[1][2] is None


def test_concurrent_expired_incident_reports_send_one_reminder(tmp_path, monkeypatch):
    clock = FakeClock()
    settings = make_settings(
        tmp_path / "concurrent-reminder.db",
        alert_email="alerts@example.test",
        smtp_host="smtp.example.test",
        smtp_from="sentinel@example.test",
        alert_repeat_interval_seconds=60,
    )
    sent = []
    sent_lock = Lock()

    def fake_notify(config, incident, token, **kwargs):
        with sent_lock:
            sent.append(incident["id"])
        return "sent"

    monkeypatch.setattr("sentinel.main.notify_new_incident", fake_notify)
    database = Database(settings.database_path, now_fn=clock)
    with TestClient(create_app(settings, database)) as test_client:
        incident_id = report(test_client).json()["incident"]["id"]
        clock.advance(seconds=70)
        barrier = Barrier(10)
        sends_before_concurrent_reports = len(sent)

        def send_report(_):
            barrier.wait()
            return report(test_client)

        with ThreadPoolExecutor(max_workers=10) as executor:
            responses = list(executor.map(send_report, range(10)))

        assert all(response.status_code == 202 for response in responses)
        assert all(response.json()["incident"]["id"] == incident_id for response in responses)
        assert test_client.app.state.database.get(incident_id)["occurrences"] == 11
        assert len(sent) - sends_before_concurrent_reports == 1


def test_each_database_connection_enables_sqlite_concurrency_pragmas(tmp_path):
    database = Database(str(tmp_path / "pragmas.db"))
    database.initialize()
    with database.connect() as connection:
        assert connection.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert connection.execute("PRAGMA synchronous").fetchone()[0] == 1
        assert connection.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_startup_retention_prunes_resolved_incidents_and_old_history(tmp_path):
    clock = FakeClock()
    settings = make_settings(tmp_path / "retention.db", retention_days=30)
    database = Database(settings.database_path, now_fn=clock)
    with TestClient(create_app(settings, database)) as test_client:
        resolved_id = report(test_client, message="resolved error").json()["incident"]["id"]
        open_id = report(test_client, message="still active error").json()["incident"]["id"]
        test_client.post(
            f"/v1/errors/{resolved_id}/status",
            headers={"X-Admin-Key": settings.admin_api_key},
            json={"status": "resolved"},
        )
        old = timestamp(clock() - timedelta(days=31))
        recent = timestamp(clock() + timedelta(days=31))
        with database.connect() as connection:
            for incident_id in (resolved_id, open_id):
                connection.execute(
                    "INSERT INTO incident_occurrences (incident_id, occurred_at) VALUES (?, ?)",
                    (incident_id, old),
                )
            connection.execute(
                """
                INSERT INTO alert_deliveries
                    (incident_id, user_id, channel, attempt, delivered, created_at)
                VALUES (?, 'default', 'email', 1, 1, ?), (?, 'default', 'email', 1, 1, ?)
                """,
                (open_id, old, open_id, recent),
            )
        clock.advance(days=31)
    with TestClient(create_app(settings, database)):
        pass

    assert database.get(resolved_id) is None
    assert database.get(open_id) is not None
    with database.connect() as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM incident_occurrences"
        ).fetchone()[0] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM alert_deliveries WHERE incident_id = ?", (open_id,)
        ).fetchone()[0] == 1


def test_velocity_alert_triggers_once_per_rolling_window(tmp_path, monkeypatch):
    clock = FakeClock()
    settings = make_settings(
        tmp_path / "velocity.db",
        alert_email="alerts@example.test",
        smtp_host="smtp.example.test",
        smtp_from="sentinel@example.test",
        velocity_alert_threshold=3,
        velocity_alert_window_seconds=60,
    )
    alerts = []

    def fake_notify(config, incident, token, **kwargs):
        alerts.append((incident["velocity_alert"], incident["recent_occurrences"]))
        return "sent"

    monkeypatch.setattr("sentinel.main.notify_new_incident", fake_notify)
    with TestClient(create_app(settings, Database(settings.database_path, now_fn=clock))) as client:
        for _ in range(4):
            report(client)
        assert alerts == [(False, 1), (True, 4)]
        for _ in range(10):
            report(client)
        assert len(alerts) == 2

        clock.advance(seconds=140)
        for _ in range(4):
            report(client)
        assert alerts[-1] == (True, 4)
        assert len(alerts) == 3


def test_alert_deliveries_are_audited_with_http_status_and_retry(tmp_path, monkeypatch):
    statuses = iter((503, 200))

    class FakeResponse:
        def __init__(self, status):
            self.status = status

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class FakeOpener:
        def open(self, request, timeout):
            assert timeout == 10
            return FakeResponse(next(statuses))

    monkeypatch.setattr(
        "sentinel.notifications.build_opener",
        lambda redirect_handler: FakeOpener(),
    )
    settings = make_settings(
        tmp_path / "delivery-audit.db",
        slack_webhook_url="https://hooks.slack.com/services/T00000000/B00000000/secret",
    )
    with TestClient(create_app(settings, Database(settings.database_path))) as client:
        incident_id = report(client).json()["incident"]["id"]
        response = client.get(
            f"/v1/errors/{incident_id}/deliveries",
            headers={"X-Admin-Key": settings.admin_api_key},
        )
    assert response.status_code == 200
    assert response.json()["deliveries"] == [
        {
            "channel": "slack",
            "attempt": 2,
            "http_status": 200,
            "delivered": True,
            "error": None,
            "created_at": response.json()["deliveries"][0]["created_at"],
        },
        {
            "channel": "slack",
            "attempt": 1,
            "http_status": 503,
            "delivered": False,
            "error": "HTTP 503",
            "created_at": response.json()["deliveries"][1]["created_at"],
        },
    ]


def test_telegram_and_generic_webhook_adapters(monkeypatch):
    payloads = []

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class FakeOpener:
        def open(self, request, timeout):
            payloads.append(json.loads(request.data))
            return FakeResponse()

    monkeypatch.setattr(
        "sentinel.notifications.build_opener",
        lambda redirect_handler: FakeOpener(),
    )
    monkeypatch.setattr(
        "sentinel.notifications.socket.getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ],
    )
    telegram = _send_webhook_attempt(
        "telegram",
        "https://api.telegram.org/bot123456:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef/sendMessage",
        "Incident alert",
        chat_id="-123456",
    )
    generic = _send_webhook_attempt(
        "generic",
        "https://hooks.example.test/incident",
        "Incident alert",
    )
    assert telegram.delivered and telegram.http_status == 200
    assert payloads[0]["chat_id"] == "-123456"
    assert payloads[0]["text"] == "Incident alert"
    assert generic.delivered
    assert payloads[1] == {"text": "Incident alert"}


def test_multi_channel_notifier_reports_partial_delivery(monkeypatch):
    def fake_send(provider, url, text, attempt=1, chat_id=None):
        return DeliveryAttempt(
            provider,
            attempt,
            200 if provider == "slack" else 400,
            provider == "slack",
            None if provider == "slack" else "HTTP 400",
        )

    monkeypatch.setattr("sentinel.notifications._send_webhook_attempt", fake_send)
    settings = make_settings(
        "unused.db",
        slack_webhook_url="https://hooks.slack.com/services/T/B/secret",
        discord_webhook_url="https://discord.com/api/webhooks/123/secret",
    )
    assert notify_new_incident(
        settings,
        {
            "id": "incident-1",
            "kind": "browser.error",
            "message": "TypeError",
            "proposal": "Inspect the stack",
            "occurrences": 1,
        },
        None,
    ) == "partial"


def test_user_provisioning_keeps_webhook_secrets_out_of_response(tmp_path):
    settings = make_settings(tmp_path / "private-webhooks.db")
    telegram_token = "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"
    generic_url = "https://hooks.example.test/incident"
    with TestClient(create_app(settings, Database(settings.database_path))) as client:
        response = client.post(
            "/v1/users",
            headers={"X-Admin-Key": settings.admin_api_key},
            json={
                "display_name": "Chat alerts",
                "telegram_bot_token": telegram_token,
                "telegram_chat_id": "-123456",
                "generic_webhook_url": generic_url,
            },
        )
    assert response.status_code == 201
    assert telegram_token not in response.text
    assert generic_url not in response.text
    assert response.json()["telegram_configured"] is True
    assert response.json()["generic_webhook_configured"] is True
    with pytest.raises(ValueError):
        UserCreate.model_validate(
            {
                "display_name": "Private endpoint",
                "generic_webhook_url": "https://127.0.0.1/webhook",
            }
        )


def test_legacy_database_schema_is_migrated(tmp_path):
    database_path = tmp_path / "legacy.db"
    legacy_fingerprint = hashlib.sha256(
        "\n".join(value.strip().lower() for value in ("browser.error", "old error", "")).encode()
    ).hexdigest()
    with Database(str(database_path)).connect() as connection:
        connection.execute(
            """
            CREATE TABLE incidents (
                id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL UNIQUE,
                kind TEXT NOT NULL, message TEXT NOT NULL, stack TEXT, url TEXT,
                environment TEXT, release TEXT, proposal TEXT NOT NULL,
                first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                occurrences INTEGER NOT NULL DEFAULT 1,
                approval_status TEXT NOT NULL DEFAULT 'pending',
                approval_token_hash TEXT NOT NULL, approval_expires_at TEXT NOT NULL,
                notification_status TEXT NOT NULL DEFAULT 'pending'
            )
            """
        )
        connection.execute(
            """
            INSERT INTO incidents (
                id, fingerprint, kind, message, proposal, first_seen, last_seen,
                approval_token_hash, approval_expires_at, notification_status
            ) VALUES ('legacy', ?, 'browser.error', 'old error',
                'inspect it', '2025-01-01T00:00:00+00:00', '2025-01-02T00:00:00+00:00',
                'hash', '2025-01-09T00:00:00+00:00', 'sent')
            """,
            (legacy_fingerprint,),
        )
    database = Database(str(database_path))
    database.initialize()
    with database.connect() as connection:
        columns = {row["name"] for row in connection.execute("PRAGMA table_info(incidents)")}
        migrated = connection.execute(
            """
            SELECT last_notification_attempt_at, notifications_sent, status, alert_count,
                   backoff_count, occurrences_since_last_alert
            FROM incidents WHERE id = 'legacy'
            """
        ).fetchone()
    assert {
        "last_notification_attempt_at", "notifications_sent", "status",
        "backoff_count", "alert_count", "occurrences_since_last_alert",
        "root_cause_hint", "suggested_fix",
    } <= columns
    assert migrated["last_notification_attempt_at"] == "2025-01-02T00:00:00+00:00"
    assert migrated["notifications_sent"] == 1
    assert migrated["status"] == "open"
    assert migrated["backoff_count"] == 1
    assert migrated["alert_count"] == 0
    assert migrated["occurrences_since_last_alert"] == 1
    with database.connect() as connection:
        connection.execute("UPDATE incidents SET status = 'muted' WHERE id = 'legacy'")
    database.initialize()
    assert database.get("legacy")["status"] == "ignored"
    existing, is_new, _, _ = database.record(
        incident_id="new",
        incident_fingerprint=fingerprint("browser.error", "old error", None),
        kind="browser.error",
        message="old error",
        stack=None,
        url=None,
        environment=None,
        release=None,
        proposal="inspect it",
        user_id="default",
        alert_enabled=False,
        alert_repeat_interval_seconds=0,
        alert_backoff_multiplier=1.0,
    )
    assert existing["id"] == "legacy"
    assert existing["occurrences"] == 2
    assert not is_new


def test_repeat_interval_rejects_spammy_values(tmp_path):
    settings = make_settings(tmp_path / "invalid.db", alert_repeat_interval_seconds=30)
    with pytest.raises(RuntimeError, match="ALERT_REPEAT_INTERVAL_SECONDS"):
        settings.validate()


def test_tenants_have_isolated_incidents_and_credentials(tmp_path, monkeypatch):
    settings = make_settings(
        tmp_path / "tenants.db",
        smtp_host="smtp.example.test",
        smtp_from="sentinel@example.test",
    )
    monkeypatch.setattr(
        "sentinel.main.notify_new_incident",
        lambda config, incident, token, **kwargs: "sent",
    )
    with TestClient(create_app(settings, Database(settings.database_path))) as test_client:
        created = test_client.post(
            "/v1/users",
            headers={"X-Admin-Key": settings.admin_api_key},
            json={
                "display_name": "Second team",
                "email": "second@example.test",
                "alert_repeat_interval_seconds": 3600,
                "alert_backoff_multiplier": 2.0,
            },
        )
        assert created.status_code == 201
        account = created.json()
        assert len(account["ingest_api_key"]) >= 32
        assert len(account["admin_api_key"]) >= 32

        primary_incident = report(test_client).json()["incident"]
        second_report = test_client.post(
            "/v1/errors",
            headers={
                "X-Sentinel-Key": account["ingest_api_key"],
                "Origin": "https://app.example.test",
            },
            json={
                "kind": "browser.error",
                "message": "TypeError: Cannot read properties of undefined",
                "stack": "at render (https://app.test/app.js:1:2)",
                "url": "https://app.test/items",
            },
        )
        second_incident = second_report.json()["incident"]
        assert primary_incident["id"] != second_incident["id"]
        assert test_client.get(
            "/v1/errors",
            headers={"X-Admin-Key": settings.admin_api_key},
        ).json()["incidents"][0]["id"] == primary_incident["id"]
        assert test_client.get(
            "/v1/errors",
            headers={"X-Admin-Key": account["admin_api_key"]},
        ).json()["incidents"][0]["id"] == second_incident["id"]
        assert test_client.get(
            f"/v1/errors/{primary_incident['id']}",
            headers={"X-Admin-Key": account["admin_api_key"]},
        ).status_code == 404
        assert test_client.post(
            f"/v1/errors/{primary_incident['id']}/approval",
            headers={"X-Admin-Key": account["admin_api_key"]},
            json={"decision": "approve"},
        ).status_code == 404
        assert test_client.post(
            f"/v1/errors/{primary_incident['id']}/status",
            headers={"X-Admin-Key": account["admin_api_key"]},
            json={"status": "resolved"},
        ).status_code == 404
        primary_dashboard = test_client.get(
            "/dashboard",
            auth=("owner", settings.admin_api_key),
        )
        secondary_dashboard = test_client.get(
            "/dashboard",
            auth=("owner", account["admin_api_key"]),
        )
        assert primary_incident["id"] in primary_dashboard.text
        assert second_incident["id"] not in primary_dashboard.text
        assert second_incident["id"] in secondary_dashboard.text
        assert primary_incident["id"] not in secondary_dashboard.text

        users = test_client.get(
            "/v1/users",
            headers={"X-Admin-Key": settings.admin_api_key},
        ).json()["users"]
        assert len(users) == 2
        assert all("ingest_api_key" not in user for user in users)
        assert test_client.get(
            "/v1/users",
            headers={"X-Admin-Key": account["admin_api_key"]},
        ).status_code == 401


def test_new_tenant_alerts_route_to_their_owner(tmp_path, monkeypatch):
    clock = FakeClock()
    settings = make_settings(
        tmp_path / "tenant-alerts.db",
        alert_email="primary@example.test",
        smtp_host="smtp.example.test",
        smtp_from="sentinel@example.test",
    )
    notified_recipients = []

    def fake_notify(user_settings, incident, token, **kwargs):
        notified_recipients.append(
            (
                user_settings.alert_email,
                user_settings.alert_repeat_interval_seconds,
                user_settings.alert_backoff_multiplier,
            )
        )
        return "sent"

    monkeypatch.setattr("sentinel.main.notify_new_incident", fake_notify)
    database = Database(settings.database_path, now_fn=clock)
    with TestClient(create_app(settings, database)) as test_client:
        account = test_client.post(
            "/v1/users",
            headers={"X-Admin-Key": settings.admin_api_key},
            json={
                "display_name": "Second team",
                "email": "second@example.test",
                "alert_repeat_interval_seconds": 3600,
                "alert_backoff_multiplier": 2.0,
            },
        ).json()
        report(test_client)
        tenant_headers = {
            "X-Sentinel-Key": account["ingest_api_key"],
            "Origin": "https://app.example.test",
        }
        tenant_payload = {"kind": "server.exception", "message": "KeyError: customer_id"}
        test_client.post(
            "/v1/errors",
            headers=tenant_headers,
            json=tenant_payload,
        )
        test_client.post("/v1/errors", headers=tenant_headers, json=tenant_payload)
        assert len(notified_recipients) == 2
        clock.advance(days=2)
        test_client.post("/v1/errors", headers=tenant_headers, json=tenant_payload)

    assert notified_recipients == [
        ("primary@example.test", 0, 1.0),
        ("second@example.test", 3600, 2.0),
        ("second@example.test", 3600, 2.0),
    ]


def test_exponential_backoff_respects_escalating_interval(tmp_path, monkeypatch):
    clock = FakeClock()
    settings = make_settings(
        tmp_path / "backoff.db",
        alert_email="alerts@example.test",
        smtp_host="smtp.example.test",
        smtp_from="sentinel@example.test",
        alert_repeat_interval_seconds=60,
        alert_backoff_multiplier=2.0,
    )
    sent = []
    monkeypatch.setattr(
        "sentinel.main.notify_new_incident",
        lambda config, incident, token, **kwargs: sent.append(incident["alert_occurrences"]) or "sent",
    )
    database = Database(settings.database_path, now_fn=clock)
    with TestClient(create_app(settings, database)) as test_client:
        report(test_client)
        clock.advance(seconds=121)
        report(test_client)
        assert len(sent) == 2

        clock.advance(seconds=241)
        reminder = report(test_client).json()["incident"]
        assert len(sent) == 3
        assert reminder["notifications_sent"] == 3
        assert reminder["backoff_count"] == 3
        assert reminder["occurrences_since_last_alert"] == 0


def test_stale_notification_claim_is_retried(tmp_path, monkeypatch):
    clock = FakeClock()
    settings = make_settings(
        tmp_path / "stale-claim.db",
        alert_email="alerts@example.test",
        smtp_host="smtp.example.test",
        smtp_from="sentinel@example.test",
    )
    attempts = []
    monkeypatch.setattr(
        "sentinel.main.notify_new_incident",
        lambda config, incident, token, **kwargs: attempts.append(incident["id"]) or "sent",
    )
    database = Database(settings.database_path, now_fn=clock)
    with TestClient(create_app(settings, database)) as test_client:
        incident_id = report(test_client).json()["incident"]["id"]
        with test_client.app.state.database.connect() as connection:
            connection.execute(
                """
                UPDATE incidents
                SET notification_status = 'sending', last_notification_attempt_at = ?
                WHERE id = ?
                """,
                (timestamp(clock()), incident_id),
            )
        clock.advance(seconds=121)
        report(test_client)
    assert attempts == [incident_id, incident_id]


def test_resolved_incident_reopens_as_regression_and_resets_backoff(tmp_path, monkeypatch):
    clock = FakeClock()
    settings = make_settings(
        tmp_path / "regression.db",
        alert_email="alerts@example.test",
        smtp_host="smtp.example.test",
        smtp_from="sentinel@example.test",
        alert_repeat_interval_seconds=60,
        alert_backoff_multiplier=2.0,
    )
    alerts = []

    def fake_notify(config, incident, token, **kwargs):
        alerts.append(incident["regression_alert"])
        return "sent"

    monkeypatch.setattr("sentinel.main.notify_new_incident", fake_notify)
    database = Database(settings.database_path, now_fn=clock)
    with TestClient(create_app(settings, database)) as test_client:
        incident_id = report(test_client, release="web-1.0.0").json()["incident"]["id"]
        assert test_client.post(
            f"/v1/errors/{incident_id}/status",
            headers={"X-Admin-Key": settings.admin_api_key},
            json={"status": "resolved"},
        ).json()["status"] == "resolved"
        regression = report(test_client, release="web-1.0.1").json()["incident"]
        assert regression["status"] == "regressed"
        assert regression["first_seen_release"] == "web-1.0.0"
        assert regression["last_seen_release"] == "web-1.0.1"
        assert regression["notifications_sent"] == 2
        assert regression["backoff_count"] == 1
        assert alerts == [False, True]

        assert test_client.post(
            f"/v1/errors/{incident_id}/status",
            headers={"X-Admin-Key": settings.admin_api_key},
            json={"status": "acknowledged"},
        ).status_code == 200
        report(test_client, release="web-1.0.1")
        assert len(alerts) == 2
        assert test_client.post(
            f"/v1/errors/{incident_id}/status",
            headers={"X-Admin-Key": "admin-test-key-for-unit-tests-only-32"},
            json={"status": "open"},
        ).status_code == 200
        report(test_client, release="web-1.0.1")
        assert alerts == [False, True, False]

        assert test_client.post(
            f"/v1/errors/{incident_id}/status",
            headers={"X-Admin-Key": settings.admin_api_key},
            json={"status": "ignored"},
        ).status_code == 200
        report(test_client, release="web-1.0.1")
        assert len(alerts) == 3
        assert test_client.post(
            f"/v1/errors/{incident_id}/status",
            headers={"X-Admin-Key": "wrong-admin-key"},
            json={"status": "resolved"},
        ).status_code == 401


def test_resolved_incident_suppresses_reminders_and_velocity_alerts(tmp_path, monkeypatch):
    clock = FakeClock()
    settings = make_settings(
        tmp_path / "resolved-reminders.db",
        alert_email="alerts@example.test",
        smtp_host="smtp.example.test",
        smtp_from="sentinel@example.test",
        alert_repeat_interval_seconds=60,
        velocity_alert_threshold=2,
    )
    alerts = []
    monkeypatch.setattr(
        "sentinel.main.notify_new_incident",
        lambda config, incident, token, **kwargs: alerts.append(incident["id"]) or "sent",
    )
    database = Database(settings.database_path, now_fn=clock)
    with TestClient(create_app(settings, database)) as test_client:
        incident_id = report(test_client, release="web-1.0.0").json()["incident"]["id"]
        test_client.post(
            f"/v1/errors/{incident_id}/status",
            headers={"X-Admin-Key": settings.admin_api_key},
            json={"status": "resolved"},
        )
        report(test_client, release="web-1.0.0")
        report(test_client, release="web-1.0.0")
        clock.advance(days=2)
        resolved = report(test_client, release="web-1.0.0").json()["incident"]

    assert alerts == [incident_id]
    assert resolved["status"] == "resolved"


def test_release_tracking_ignores_out_of_order_older_release(tmp_path):
    settings = make_settings(tmp_path / "release-order.db")
    with TestClient(create_app(settings, Database(settings.database_path))) as test_client:
        incident_id = report(test_client, release="web-1.0.2").json()["incident"]["id"]
        report(test_client, release="web-1.0.1")
        incident = test_client.get(
            f"/v1/errors/{incident_id}",
            headers={"X-Admin-Key": settings.admin_api_key},
        ).json()
        assert incident["incident"]["release"] == "web-1.0.2"
        assert incident["incident"]["first_seen_release"] == "web-1.0.2"
        assert incident["incident"]["last_seen_release"] == "web-1.0.1"

        assert test_client.post(
            f"/v1/errors/{incident_id}/status",
            headers={"X-Admin-Key": settings.admin_api_key},
            json={"status": "resolved"},
        ).status_code == 200
        same_release = report(test_client, release="web-1.0.2").json()["incident"]
        assert same_release["status"] == "resolved"


def test_webhook_delivers_digest_content(tmp_path, monkeypatch):
    calls = []

    def fake_send(provider, url, text, attempt=1, chat_id=None):
        calls.append((provider, url, text))
        return DeliveryAttempt(provider, attempt, 200, True)

    monkeypatch.setattr("sentinel.notifications._send_webhook_attempt", fake_send)
    settings = make_settings(
        tmp_path / "webhook.db",
        slack_webhook_url="https://hooks.slack.com/services/T00000000/B00000000/secret",
    )
    incident = {
        "id": "incident-1",
        "kind": "browser.error",
        "message": "TypeError",
        "proposal": "Inspect the stack",
        "occurrences": 20,
        "notifications_sent": 1,
        "alert_occurrences": 7,
        "alert_total_occurrences": 20,
        "regression_alert": False,
        "root_cause_hint": "A response field is missing.",
        "suggested_fix": "Validate the response schema before rendering.",
    }
    assert notify_new_incident(settings, incident, None) == "sent"
    assert calls[0][0] == "slack"
    assert "Seen 7 times since last alert (Total: 20)" in calls[0][2]
    assert "AI root-cause hint: A response field is missing." in calls[0][2]
    assert "AI suggested fix: Validate the response schema before rendering." in calls[0][2]


def test_email_reminder_subject_and_body_include_digest(tmp_path, monkeypatch):
    sent_messages = []

    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def ehlo(self):
            pass

        def starttls(self, **kwargs):
            pass

        def send_message(self, message):
            sent_messages.append(message)

    monkeypatch.setattr("sentinel.notifications.smtplib.SMTP", FakeSMTP)
    settings = make_settings(
        tmp_path / "email-digest.db",
        alert_email="alerts@example.test",
        smtp_host="smtp.example.test",
        smtp_from="sentinel@example.test",
    )
    incident = {
        "id": "incident-1",
        "kind": "browser.error",
        "message": "TypeError",
        "proposal": "Inspect the stack",
        "occurrences": 20,
        "notifications_sent": 2,
        "alert_occurrences": 7,
        "alert_total_occurrences": 20,
        "regression_alert": False,
    }
    assert notify_new_incident(settings, incident, None) == "sent"
    digest = "Seen 7 times since last alert (Total: 20)"
    assert digest in sent_messages[0]["Subject"]
    assert digest in sent_messages[0].get_content()
    incident["regression_alert"] = True
    assert notify_new_incident(settings, incident, None) == "sent"
    assert "[REGRESSION]" in sent_messages[1]["Subject"]
    assert "Priority: HIGH" in sent_messages[1].get_content()


def test_webhook_payloads_prevent_chat_mentions_and_use_expected_shapes(monkeypatch):
    payloads = []

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class FakeOpener:
        def open(self, request, timeout):
            assert timeout == 10
            payloads.append(json.loads(request.data))
            return FakeResponse()

    monkeypatch.setattr(
        "sentinel.notifications.build_opener",
        lambda redirect_handler: FakeOpener(),
    )
    assert _send_webhook(
        "slack",
        "https://hooks.slack.com/services/T/B/secret",
        "Potential mention <!channel>",
    )
    assert payloads[0]["mrkdwn"] is False
    assert payloads[0]["parse"] == "none"
    assert "&lt;!channel&gt;" in payloads[0]["text"]
    assert _send_webhook(
        "discord",
        "https://discord.com/api/webhooks/123/secret",
        "Potential mention @everyone",
    )
    assert payloads[1]["allowed_mentions"] == {"parse": []}


def test_user_creation_requires_smtp_and_valid_reminder(tmp_path):
    settings = make_settings(tmp_path / "no-smtp.db")
    with TestClient(create_app(settings, Database(settings.database_path))) as test_client:
        assert test_client.post(
            "/v1/users",
            headers={"X-Admin-Key": settings.admin_api_key},
            json={"display_name": "Second team", "email": "second@example.test"},
        ).status_code == 503
        assert test_client.post(
            "/v1/users",
            headers={"X-Admin-Key": settings.admin_api_key},
            json={
                "display_name": "Second team",
                "email": "second@example.test",
                "alert_repeat_interval_seconds": 30,
            },
        ).status_code == 422


def test_webhook_only_owner_can_be_provisioned_without_email(tmp_path):
    settings = make_settings(tmp_path / "webhook-only.db")
    with TestClient(create_app(settings, Database(settings.database_path))) as test_client:
        created = test_client.post(
            "/v1/users",
            headers={"X-Admin-Key": settings.admin_api_key},
            json={
                "display_name": "Chat alerts",
                "slack_webhook_url": "https://hooks.slack.com/services/T00000000/B00000000/secret",
            },
        )
        assert created.status_code == 201
        account = created.json()
        assert account["slack_webhook_configured"] is True
        assert "slack_webhook_url" not in account
        users = test_client.get(
            "/v1/users",
            headers={"X-Admin-Key": settings.admin_api_key},
        ).json()["users"]
        second_user = next(user for user in users if user["id"] == account["id"])
        assert second_user["slack_webhook_configured"] is True
        assert "slack_webhook_url" not in second_user
        assert test_client.post(
            "/v1/users",
            headers={"X-Admin-Key": settings.admin_api_key},
            json={
                "display_name": "Invalid endpoint",
                "slack_webhook_url": "https://attacker.example/collect",
            },
        ).status_code == 422


def test_default_backoff_multiplier_is_validated():
    settings = make_settings("not-opened.db", alert_backoff_multiplier=1.0)
    settings.validate()
    with pytest.raises(RuntimeError, match="ALERT_BACKOFF_MULTIPLIER"):
        replace(settings, alert_backoff_multiplier=10.1).validate()
    with pytest.raises(RuntimeError, match="AI_TRIAGE_MODEL"):
        replace(settings, ai_triage_model="../remote-model").validate()
    with pytest.raises(RuntimeError, match="AI_TRIAGE_ALERT_WAIT_SECONDS"):
        replace(settings, ai_triage_alert_wait_seconds=11).validate()


def test_invalid_report_and_request_size_are_rejected(client):
    assert client.post(
        "/v1/errors",
        headers={
            "X-Sentinel-Key": "ingest-test-key-for-unit-tests-only-32",
            "Origin": "https://app.example.test",
        },
        json={"kind": "", "message": "bad"},
    ).status_code == 422
    assert client.post(
        "/v1/errors",
        headers={
            "X-Sentinel-Key": "ingest-test-key-for-unit-tests-only-32",
            "Origin": "https://app.example.test",
        },
        content='{"kind":"error","message":"' + ("x" * (65 * 1024)) + '"}',
    ).status_code == 413


def test_cors_is_restricted_to_configured_origin(client):
    allowed = client.options(
        "/v1/errors",
        headers={
            "Origin": "https://app.example.test",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "x-sentinel-key,content-type",
        },
    )
    denied = client.options(
        "/v1/errors",
        headers={
            "Origin": "https://attacker.example",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "x-sentinel-key,content-type",
        },
    )
    assert allowed.headers.get("access-control-allow-origin") == "https://app.example.test"
    assert "access-control-allow-origin" not in denied.headers
