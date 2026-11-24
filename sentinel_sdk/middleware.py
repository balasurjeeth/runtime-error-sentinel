from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from sentinel_sdk.client import SentinelClient, scrub_headers


def _request_metadata(
    method: str,
    route: str,
    status_code: int,
    headers: Iterable[tuple[str, Any]],
) -> dict[str, Any]:
    return {
        "method": method or "UNKNOWN",
        "route": route or "/",
        "status_code": status_code,
        "headers": scrub_headers(headers),
    }


class SentinelASGIMiddleware:
    """Capture unhandled ASGI request exceptions and re-raise them unchanged."""

    def __init__(self, app: Callable[..., Any], client: SentinelClient):
        self.app = app
        self.client = client

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        status_code = 500

        async def send_with_status(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, send_with_status)
        except Exception as error:
            route_info = scope.get("route")
            route = getattr(route_info, "path", None) or scope.get("path", "/")
            headers = [
                (name.decode("latin-1"), value.decode("latin-1"))
                for name, value in scope.get("headers", [])
            ]
            self.client.capture_exception(
                error,
                kind="python.asgi.exception",
                request_metadata=_request_metadata(
                    scope.get("method", "UNKNOWN"),
                    route,
                    status_code,
                    headers,
                ),
            )
            raise


class SentinelWSGIMiddleware:
    """Capture unhandled WSGI exceptions and re-raise them unchanged."""

    def __init__(
        self,
        app: Callable[..., Any],
        client: SentinelClient,
        *,
        capture_unhandled: bool = True,
    ):
        self.app = app
        self.client = client
        self.capture_unhandled = capture_unhandled

    def _capture(self, error: Exception, environ: dict[str, Any], status_code: int):
        headers = []
        for name, value in environ.items():
            if name.startswith("HTTP_"):
                header_name = name[5:].replace("_", "-")
                headers.append((header_name, value))
            elif name in {"CONTENT_TYPE", "CONTENT_LENGTH"}:
                headers.append((name.replace("_", "-"), value))
        route = (
            environ.get("werkzeug.route")
            or environ.get("route")
            or environ.get("PATH_INFO")
            or "/"
        )
        self.client.capture_exception(
            error,
            kind="python.wsgi.exception",
            request_metadata=_request_metadata(
                environ.get("REQUEST_METHOD", "UNKNOWN"),
                str(route),
                status_code,
                headers,
            ),
        )

    def __call__(self, environ, start_response):
        status_code = 500

        def capture_status(status, headers, exc_info=None):
            nonlocal status_code
            try:
                status_code = int(status.split(" ", 1)[0])
            except (TypeError, ValueError):
                status_code = 500
            return start_response(status, headers, exc_info)

        try:
            result = self.app(environ, capture_status)
        except Exception as error:
            if self.capture_unhandled:
                self._capture(error, environ, status_code)
            raise

        def iterate():
            try:
                yield from result
            except Exception as error:
                if self.capture_unhandled:
                    self._capture(error, environ, status_code)
                raise
            finally:
                close = getattr(result, "close", None)
                if callable(close):
                    close()

        return iterate()


class SentinelFlaskMiddleware:
    """Install request-exception reporting on a Flask app without requiring Flask here."""

    def __init__(self, app: Any, client: SentinelClient):
        try:
            from flask import got_request_exception, request
        except ImportError as error:
            raise RuntimeError(
                "Install Flask to use SentinelFlaskMiddleware"
            ) from error

        self.app = app
        self.client = client
        self._original_wsgi_app = app.wsgi_app
        self._signal = got_request_exception
        self._request = request
        self._receiver = self._capture_flask_exception
        self._signal.connect(self._receiver, app, weak=False)
        self._middleware = SentinelWSGIMiddleware(
            app.wsgi_app,
            client,
            capture_unhandled=False,
        )
        app.wsgi_app = self._middleware

    def _capture_flask_exception(self, sender: Any, exception: Exception, **_: Any) -> None:
        if sender is not self.app:
            return
        request = self._request
        route = request.url_rule.rule if request.url_rule else request.path
        self.client.capture_exception(
            exception,
            kind="python.flask.exception",
            request_metadata=_request_metadata(
                request.method,
                route,
                500,
                request.headers.items(),
            ),
        )

    def uninstall(self) -> None:
        self._signal.disconnect(self._receiver, self.app)
        if self.app.wsgi_app is self._middleware:
            self.app.wsgi_app = self._original_wsgi_app
