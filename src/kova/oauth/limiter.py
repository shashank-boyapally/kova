"""In-memory throttle for password sign-ins (per email and per client address)."""

from __future__ import annotations

import time
from collections import defaultdict, deque

WINDOW_S = 15 * 60
MAX_FAILURES = 5


class LoginLimiter:
    def __init__(self, window_s: float = WINDOW_S, max_failures: int = MAX_FAILURES) -> None:
        self.window_s = window_s
        self.max_failures = max_failures
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def _recent(self, key: str) -> deque[float]:
        q = self._failures[key]
        cutoff = time.monotonic() - self.window_s
        while q and q[0] < cutoff:
            q.popleft()
        return q

    def blocked(self, *keys: str) -> bool:
        return any(len(self._recent(k)) >= self.max_failures for k in keys)

    def failed(self, *keys: str) -> None:
        now = time.monotonic()
        for k in keys:
            self._recent(k).append(now)

    def succeeded(self, *keys: str) -> None:
        for k in keys:
            self._failures.pop(k, None)
