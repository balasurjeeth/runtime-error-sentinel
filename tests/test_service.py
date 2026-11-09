from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sentinel.config import Settings
from sentinel.database import Database
from sentinel.main import create_app


@pytest.fixture
def client(tmp_path):
    settings = Settings(
        ingest_api_key="ingest-test-key-for-unit-tests-only-32",
        admin_api_key="admin-test-key-for-unit-tests-only-32",
        database_path=str(tmp_path / "incidents.db"),
        allowed_origins=("https://app.example.test",),
        public_base_url=None,
        alert_email=None,
        smtp_host=None,
        smtp_port=587,
        smtp_username=None,
        smtp_password=None,
        smtp_from=None,
        smtp_use_ssl=False,
    )
    with TestClient(create_app(settings, Database(settings.database_path))) as test_client:
        yield test_client


def report(client, message="TypeError: Cannot read properties of undefined"):
    return client.post(
        "/v1/errors",
        headers={"X-Ingest-Key": "ingest-test-key-for-unit-tests-only-32"},
        json={
            "kind": "browser.error",
            "message": message,
            "stack": "at render (https://app.test/app.js:1:2)",
            "url": "https://app.test/items?session=private#details",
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


def test_email_approval_requires_post_and_consumes_token(client):
    import hashlib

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
    approved = client.post(
        f"/approve/{incident_id}",
        data={"token": token, "decision": "approve"},
    )
    assert approved.status_code == 200
    assert "did not modify any code" in approved.text
    assert client.post(
        f"/approve/{incident_id}",
        data={"token": token, "decision": "reject"},
    ).status_code == 410


def test_invalid_report_and_request_size_are_rejected(client):
    assert client.post(
        "/v1/errors",
        headers={"X-Ingest-Key": "ingest-test-key-for-unit-tests-only-32"},
        json={"kind": "", "message": "bad"},
    ).status_code == 422
    assert client.post(
        "/v1/errors",
        headers={"X-Ingest-Key": "ingest-test-key-for-unit-tests-only-32"},
        content='{"kind":"error","message":"' + ("x" * (25 * 1024)) + '"}',
    ).status_code == 413


def test_cors_is_restricted_to_configured_origin(client):
    allowed = client.options(
        "/v1/errors",
        headers={
            "Origin": "https://app.example.test",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "x-ingest-key,content-type",
        },
    )
    denied = client.options(
        "/v1/errors",
        headers={
            "Origin": "https://attacker.example",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "x-ingest-key,content-type",
        },
    )
    assert allowed.headers.get("access-control-allow-origin") == "https://app.example.test"
    assert "access-control-allow-origin" not in denied.headers
