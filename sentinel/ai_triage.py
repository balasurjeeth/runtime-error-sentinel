from __future__ import annotations

import json
import logging
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any
from urllib.request import Request, urlopen

from sentinel.analysis import scrub_sensitive_text
from sentinel.database import Database

logger = logging.getLogger(__name__)
OLLAMA_GENERATE_URL = "http://127.0.0.1:11434/api/generate"


class OllamaTriageWorker:
    MAX_PENDING_JOBS = 100

    def __init__(self, database: Database, model: str | None):
        self.database = database
        self.model = model
        self._executor = ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="sentinel-ai-triage",
        ) if model else None
        self._pending_jobs = threading.BoundedSemaphore(self.MAX_PENDING_JOBS)

    @property
    def enabled(self) -> bool:
        return self._executor is not None

    def submit(self, incident: dict[str, Any]) -> Future[None] | None:
        if self._executor is None:
            return None
        if not self._pending_jobs.acquire(blocking=False):
            logger.warning("Local AI triage queue is full; skipping incident %s", incident["id"])
            return None
        try:
            future = self._executor.submit(self._triage_and_store, incident.copy())
        except Exception as error:
            self._pending_jobs.release()
            logger.warning(
                "Local AI triage could not be queued for incident %s: %s",
                incident["id"],
                type(error).__name__,
            )
            return None
        future.add_done_callback(lambda _: self._pending_jobs.release())
        return future

    def _triage_and_store(self, incident: dict[str, Any]) -> None:
        prompt = (
            "Analyze this runtime error. Use only the supplied data. "
            "Return JSON with concise string fields root_cause_hint and suggested_fix. "
            "Do not include secrets or repeat sensitive values. Do not claim certainty. "
            "A suggested fix is advice only; do not modify code.\n"
            f"Error type: {incident['kind']}\n"
            f"Message: {incident['message']}\n"
            f"Stack trace:\n{incident.get('stack') or '[not provided]'}\n"
            f"Recent breadcrumbs: {incident.get('breadcrumbs') or '[]'}"
        )
        request = Request(
            OLLAMA_GENERATE_URL,
            data=json.dumps(
                {
                    "model": self.model,
                    "prompt": prompt,
                    "stream": False,
                    "format": "json",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=5) as response:
                result = json.loads(response.read(64 * 1024))
            content = result.get("response")
            if not isinstance(content, str):
                raise TypeError("Ollama response did not contain generated text")
            triage = json.loads(content)
            raw_hint = triage.get("root_cause_hint")
            raw_fix = triage.get("suggested_fix")
            if not isinstance(raw_hint, str) or not isinstance(raw_fix, str):
                raise TypeError("Ollama triage fields must be strings")
            hint = scrub_sensitive_text(raw_hint)
            fix = scrub_sensitive_text(raw_fix)
            if not hint or not hint.strip():
                raise ValueError("Ollama response did not contain a root-cause hint")
            if not fix or not fix.strip():
                raise ValueError("Ollama response did not contain a suggested fix")
            if not self.database.update_ai_triage(
                incident["id"], hint.strip(), fix.strip()
            ):
                logger.warning("AI triage result could not be stored for incident %s", incident["id"])
        except Exception as error:
            logger.warning(
                "Local AI triage failed for incident %s: %s",
                incident["id"],
                type(error).__name__,
            )

    def shutdown(self) -> None:
        if self._executor is not None:
            self._executor.shutdown(wait=True, cancel_futures=True)
