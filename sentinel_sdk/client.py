from __future__ import annotations

import json
import logging
import queue
import sys
import threading
import traceback as traceback_module
from collections.abc import Callable, Iterable, Mapping
from types import TracebackType
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

logger = logging.getLogger("sentinel_sdk")
_SENSITIVE_HEADER_PARTS = (
    "password",
    "token",
    "authorization",
    "cookie",
    "secret",
    "api-key",
    "apikey",
)


def scrub_headers(
    headers: Mapping[str, Any] | Iterable[tuple[str, Any]],
) -> dict[str, str]:
    pairs = headers.items() if isinstance(headers, Mapping) else headers
    clean: dict[str, str] = {}
    for name, value in pairs:
        normalized_name = str(name)[:100]
        if any(part in normalized_name.casefold() for part in _SENSITIVE_HEADER_PARTS):
            continue
        if len(clean) >= 50:
            break
        clean[normalized_name] = str(value).replace("\r", " ").replace("\n", " ")[:2000]
    return clean


class SentinelClient:
    """Queue error reports and deliver them from a daemon worker thread."""

    def __init__(
        self,
        base_url: str,
        project_token: str,
        *,
        origin: str,
        environment: str | None = None,
        release: str | None = None,
        queue_size: int = 256,
        timeout: float = 2.0,
    ):
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must use HTTP or HTTPS")
        if not project_token:
            raise ValueError("project_token is required")
        if not origin.startswith(("http://", "https://")):
            raise ValueError("origin must use HTTP or HTTPS")
        if queue_size < 1:
            raise ValueError("queue_size must be positive")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.endpoint = f"{base_url.rstrip('/')}/v1/errors"
        self.project_token = project_token
        self.origin = origin
        self.environment = environment
        self.release = release
        self.timeout = timeout
        self._queue: queue.Queue[dict[str, Any] | None] = queue.Queue(queue_size)
        self._lock = threading.Lock()
        self._dropped_reports = 0
        self._closed = False
        self._worker = threading.Thread(
            target=self._run,
            name="sentinel-sdk-reporter",
            daemon=True,
        )
        self._worker.start()

    @property
    def dropped_reports(self) -> int:
        with self._lock:
            return self._dropped_reports

    def capture_exception(
        self,
        exception: BaseException,
        *,
        kind: str = "python.exception",
        request_metadata: Mapping[str, Any] | None = None,
        traceback: TracebackType | None = None,
    ) -> bool:
        try:
            exception_type = type(exception).__name__
            message = str(exception)
            stack = "".join(
                traceback_module.format_exception(
                    type(exception),
                    exception,
                    traceback if traceback is not None else exception.__traceback__,
                )
            )
            payload: dict[str, Any] = {
                "kind": kind[:80],
                "message": f"{exception_type}: {message}"[:2000],
                "stack": stack[-16000:],
                "environment": self.environment,
                "release": self.release,
            }
            if request_metadata is not None:
                payload["request_metadata"] = {
                    "method": str(request_metadata.get("method", "UNKNOWN"))[:16],
                    "route": str(request_metadata.get("route", "/"))[:2048],
                    "status_code": int(request_metadata.get("status_code", 500)),
                    "headers": scrub_headers(request_metadata.get("headers", {})),
                }
            payload = {key: value for key, value in payload.items() if value is not None}
            with self._lock:
                if self._closed:
                    self._dropped_reports += 1
                    return False
                try:
                    self._queue.put_nowait(payload)
                except queue.Full:
                    self._dropped_reports += 1
                    return False
            return True
        except Exception:
            logger.exception("Could not enqueue an error report")
            return False

    def _run(self) -> None:
        while True:
            payload = self._queue.get()
            try:
                if payload is None:
                    return
                self._send(payload)
            except Exception:
                logger.exception("Could not send an error report")
            finally:
                self._queue.task_done()

    def _send(self, payload: dict[str, Any]) -> None:
        request = Request(
            self.endpoint,
            data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "X-Sentinel-Key": self.project_token,
                "Origin": self.origin,
            },
            method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                if response.status >= 400:
                    logger.warning("Sentinel rejected an error report: HTTP %s", response.status)
        except HTTPError as error:
            logger.warning("Sentinel rejected an error report: HTTP %s", error.code)
        except (URLError, TimeoutError, OSError):
            logger.warning("Sentinel could not be reached; the error report was dropped")

    def close(self, timeout: float = 1.0) -> bool:
        with self._lock:
            if self._closed:
                return not self._worker.is_alive()
            self._closed = True
        try:
            self._queue.put(None, timeout=max(0.0, timeout))
        except queue.Full:
            logger.warning("Sentinel SDK queue did not drain before shutdown")
            return False
        self._worker.join(max(0.0, timeout))
        return not self._worker.is_alive()

    def __enter__(self) -> SentinelClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def install_global_hooks(client: SentinelClient) -> Callable[[], None]:
    """Install exception hooks, preserving and chaining the previous hooks."""
    previous_sys_hook = sys.excepthook
    previous_thread_hook = threading.excepthook

    def sys_hook(
        exception_type: type[BaseException],
        exception: BaseException,
        traceback: TracebackType | None,
    ) -> None:
        client.capture_exception(
            exception,
            kind="python.unhandled",
            traceback=traceback,
        )
        previous_sys_hook(exception_type, exception, traceback)

    def thread_hook(args: threading.ExceptHookArgs) -> None:
        client.capture_exception(
            args.exc_value,
            kind="python.thread_unhandled",
            traceback=args.exc_traceback,
        )
        previous_thread_hook(args)

    sys.excepthook = sys_hook
    threading.excepthook = thread_hook

    def uninstall() -> None:
        if sys.excepthook is sys_hook:
            sys.excepthook = previous_sys_hook
        if threading.excepthook is thread_hook:
            threading.excepthook = previous_thread_hook

    return uninstall
