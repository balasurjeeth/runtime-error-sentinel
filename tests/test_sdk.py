from __future__ import annotations

import asyncio
import json
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from sentinel_sdk import (
    SentinelASGIMiddleware,
    SentinelClient,
    SentinelFlaskMiddleware,
    SentinelWSGIMiddleware,
    install_global_hooks,
)


class FakeClient:
    def __init__(self):
        self.captures = []

    def capture_exception(self, exception, **kwargs):
        self.captures.append((exception, kwargs))
        return True


def test_client_sends_in_background_with_release_metadata_and_scrubbed_headers(monkeypatch):
    sent = threading.Event()
    requests = []

    class Response:
        status = 202

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

    def fake_urlopen(request, timeout):
        requests.append((request, timeout))
        sent.set()
        return Response()

    monkeypatch.setattr("sentinel_sdk.client.urlopen", fake_urlopen)
    client = SentinelClient(
        "https://sentinel.example",
        "project-key",
        origin="https://service.example",
        environment="production",
        release="v1.2.0",
    )
    try:
        error = ValueError("invalid input")
        assert client.capture_exception(
            error,
            request_metadata={
                "method": "POST",
                "route": "/checkout",
                "status_code": 500,
                "headers": {
                    "Accept": "application/json",
                    "Authorization": "Bearer secret",
                    "X-Api-Key": "private",
                },
            },
        )
        assert sent.wait(1)
        request, timeout = requests[0]
        payload = json.loads(request.data)
        assert request.full_url == "https://sentinel.example/v1/errors"
        assert request.get_header("X-sentinel-key") == "project-key"
        assert request.get_header("Origin") == "https://service.example"
        assert timeout == 2.0
        assert payload["environment"] == "production"
        assert payload["release"] == "v1.2.0"
        assert payload["message"] == "ValueError: invalid input"
        assert payload["request_metadata"] == {
            "method": "POST",
            "route": "/checkout",
            "status_code": 500,
            "headers": {"Accept": "application/json"},
        }
    finally:
        assert client.close()


def test_full_sdk_queue_drops_excess_reports_without_blocking(monkeypatch):
    entered = threading.Event()
    release = threading.Event()

    class Response:
        status = 202

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

    def slow_urlopen(*_args, **_kwargs):
        entered.set()
        assert release.wait(2)
        return Response()

    monkeypatch.setattr("sentinel_sdk.client.urlopen", slow_urlopen)
    client = SentinelClient(
        "https://sentinel.example",
        "project-key",
        origin="https://service.example",
        queue_size=1,
        timeout=1,
    )
    try:
        assert client.capture_exception(RuntimeError("first"))
        assert entered.wait(1)
        assert client.capture_exception(RuntimeError("queued"))
        started = time.monotonic()
        assert not client.capture_exception(RuntimeError("dropped"))
        assert time.monotonic() - started < 0.5
        assert client.dropped_reports == 1
    finally:
        release.set()
        assert client.close(timeout=2)


def test_global_hooks_report_and_chain_previous_handlers(monkeypatch):
    client = FakeClient()
    calls = []
    monkeypatch.setattr(sys, "excepthook", lambda *args: calls.append(("sys", args)))
    monkeypatch.setattr(
        threading,
        "excepthook",
        lambda args: calls.append(("thread", args.exc_value)),
    )
    uninstall = install_global_hooks(client)
    error = ValueError("unhandled")
    try:
        sys.excepthook(ValueError, error, None)
        thread_args = SimpleNamespace(exc_value=error, exc_traceback=None)
        threading.excepthook(thread_args)
        assert [item[1]["kind"] for item in client.captures] == [
            "python.unhandled",
            "python.thread_unhandled",
        ]
        assert calls == [("sys", (ValueError, error, None)), ("thread", error)]
    finally:
        uninstall()


def test_asgi_middleware_attaches_route_status_and_scrubbed_headers():
    client = FakeClient()

    async def app(*_):
        raise RuntimeError("request failed")

    middleware = SentinelASGIMiddleware(app, client)
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/orders/42",
        "route": SimpleNamespace(path="/orders/{order_id}"),
        "headers": [
            (b"accept", b"application/json"),
            (b"authorization", b"Bearer private"),
        ],
    }

    async def run():
        with pytest.raises(RuntimeError, match="request failed"):
            await middleware(scope, lambda: None, lambda _: None)

    asyncio.run(run())
    _, kwargs = client.captures[0]
    assert kwargs["kind"] == "python.asgi.exception"
    assert kwargs["request_metadata"] == {
        "method": "POST",
        "route": "/orders/{order_id}",
        "status_code": 500,
        "headers": {"accept": "application/json"},
    }


def test_asgi_middleware_integrates_with_fastapi():
    fastapi = pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    client = FakeClient()
    app = fastapi.FastAPI()

    @app.get("/widgets/{widget_id}")
    def fail(widget_id: str):
        raise ValueError(f"bad widget {widget_id}")

    app.add_middleware(SentinelASGIMiddleware, client=client)
    with TestClient(app, raise_server_exceptions=False) as test_client:
        response = test_client.get("/widgets/17", headers={"X-Trace": "trace"})
    assert response.status_code == 500
    _, kwargs = client.captures[0]
    assert kwargs["kind"] == "python.asgi.exception"
    assert kwargs["request_metadata"]["method"] == "GET"
    assert kwargs["request_metadata"]["route"] == "/widgets/{widget_id}"
    assert kwargs["request_metadata"]["status_code"] == 500
    assert kwargs["request_metadata"]["headers"]["x-trace"] == "trace"


def test_wsgi_middleware_captures_raised_exceptions():
    client = FakeClient()

    def app(_environ, _start_response):
        raise LookupError("wsgi failed")

    middleware = SentinelWSGIMiddleware(app, client)
    environ = {
        "REQUEST_METHOD": "GET",
        "PATH_INFO": "/items",
        "HTTP_ACCEPT": "text/html",
        "HTTP_COOKIE": "private",
    }
    with pytest.raises(LookupError, match="wsgi failed"):
        middleware(environ, lambda *_: None)
    _, kwargs = client.captures[0]
    assert kwargs["request_metadata"] == {
        "method": "GET",
        "route": "/items",
        "status_code": 500,
        "headers": {"ACCEPT": "text/html"},
    }


def test_wsgi_middleware_captures_iterable_failures():
    client = FakeClient()

    def app(_environ, _start_response):
        def body():
            yield b"partial"
            raise RuntimeError("stream failed")

        return body()

    middleware = SentinelWSGIMiddleware(app, client)
    response = middleware(
        {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": "/stream",
            "HTTP_ACCEPT": "text/plain",
        },
        lambda *_: None,
    )
    assert next(response) == b"partial"
    with pytest.raises(RuntimeError, match="stream failed"):
        next(response)
    assert client.captures[0][1]["request_metadata"]["route"] == "/stream"


def test_flask_middleware_reports_handled_exceptions_when_flask_is_installed():
    flask = pytest.importorskip("flask")
    client = FakeClient()
    app = flask.Flask(__name__)
    app.testing = False

    @app.get("/items/<item_id>")
    def fail(item_id):
        raise ValueError(f"failed item {item_id}")

    integration = SentinelFlaskMiddleware(app, client)
    try:
        response = app.test_client().get("/items/17", headers={"X-Trace": "trace"})
        assert response.status_code == 500
        _, kwargs = client.captures[0]
        assert kwargs["kind"] == "python.flask.exception"
        metadata = kwargs["request_metadata"]
        assert metadata["method"] == "GET"
        assert metadata["route"] == "/items/<item_id>"
        assert metadata["status_code"] == 500
        assert metadata["headers"]["X-Trace"] == "trace"
        assert "Cookie" not in metadata["headers"]
    finally:
        integration.uninstall()
