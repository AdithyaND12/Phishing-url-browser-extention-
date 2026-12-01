"""Thread-safe in-memory TTL cache for URL verdicts."""

import threading
import time
from typing import Any, Optional

from phishing_checker.config import CACHE_TTL_SECONDS


class VerdictCache:
    """In-memory TTL cache keyed by normalized URL."""

    def __init__(self, ttl_seconds: int = CACHE_TTL_SECONDS, max_size: int = 10000) -> None:
        self.ttl_seconds = ttl_seconds
        self.max_size = max_size
        self._store: dict[str, tuple[float, dict[str, Any]]] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> Optional[dict[str, Any]]:
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            expires_at, value = entry
            if now >= expires_at:
                del self._store[key]
                return None
            return dict(value)

    def set(self, key: str, value: dict[str, Any]) -> None:
        now = time.monotonic()
        with self._lock:
            if len(self._store) >= self.max_size:
                oldest = sorted(self._store.items(), key=lambda kv: kv[1][0])[: max(1, self.max_size // 10)]
                for k, _ in oldest:
                    self._store.pop(k, None)
            self._store[key] = (now + self.ttl_seconds, dict(value))

    def invalidate(self) -> None:
        with self._lock:
            self._store.clear()

    def size(self) -> int:
        with self._lock:
            return len(self._store)


verdict_cache = VerdictCache()
