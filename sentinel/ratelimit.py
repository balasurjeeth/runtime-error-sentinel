from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Callable


@dataclass
class _Bucket:
    tokens: float
    updated_at: float


class TokenBucketRateLimiter:
    MAX_BUCKETS = 100_000
    MAX_IDLE_SECONDS = 3600

    def __init__(self, now_fn: Callable[[], float] = time.monotonic):
        self.now_fn = now_fn
        self._buckets: OrderedDict[str, _Bucket] = OrderedDict()
        self._lock = threading.Lock()

    def consume(
        self,
        limits: Iterable[tuple[str, int, float]],
    ) -> float | None:
        now = self.now_fn()
        with self._lock:
            while self._buckets:
                key, bucket = next(iter(self._buckets.items()))
                if now - bucket.updated_at <= self.MAX_IDLE_SECONDS:
                    break
                self._buckets.pop(key)

            checks = []
            retry_after = 0.0
            for key, capacity, refill_per_second in limits:
                bucket = self._buckets.get(key)
                if bucket is None:
                    available = float(capacity)
                else:
                    elapsed = max(0.0, now - bucket.updated_at)
                    available = min(
                        float(capacity),
                        bucket.tokens + elapsed * refill_per_second,
                    )
                if available < 1:
                    retry_after = max(
                        retry_after,
                        (1 - available) / refill_per_second,
                    )
                checks.append((key, capacity, available))

            for key, capacity, available in checks:
                self._buckets[key] = _Bucket(
                    tokens=available - 1 if retry_after == 0 else available,
                    updated_at=now,
                )
                self._buckets.move_to_end(key)
            while len(self._buckets) > self.MAX_BUCKETS:
                self._buckets.popitem(last=False)

            return retry_after or None
