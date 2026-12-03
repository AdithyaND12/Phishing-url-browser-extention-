"""Authentication and in-memory request limiting for the HTTP service."""

import hmac
import threading
import time
from collections import defaultdict, deque

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from phishing_checker import config

basic_auth = HTTPBasic(auto_error=False)


def require_admin(credentials: HTTPBasicCredentials | None = Depends(basic_auth)) -> None:
    if len(config.ADMIN_PASSWORD) < 12:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Admin password is not configured.")
    if credentials is None or not (
        hmac.compare_digest(credentials.username, "admin")
        and hmac.compare_digest(credentials.password, config.ADMIN_PASSWORD)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin authentication required.",
            headers={"WWW-Authenticate": "Basic"},
        )


class RequestRateLimiter:
    """Bounded sliding-window limiter keyed by client address."""

    def __init__(self) -> None:
        self._requests: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window_seconds: int = 60) -> bool:
        now = time.monotonic()
        with self._lock:
            requests = self._requests[key]
            while requests and now - requests[0] >= window_seconds:
                requests.popleft()
            if len(requests) >= limit:
                return False
            requests.append(now)
            if len(self._requests) > 10_000:
                stale_keys = [client for client, stamps in self._requests.items() if not stamps or now - stamps[-1] >= window_seconds]
                for client in stale_keys:
                    self._requests.pop(client, None)
            while len(self._requests) > 10_000:
                self._requests.pop(next(iter(self._requests)))
            return True


rate_limiter = RequestRateLimiter()


def enforce_request_security(request: Request) -> None:
    """Authenticate API calls and enforce their configured per-client limit."""
    path = request.url.path
    is_api = path in {"/verdict", "/report", "/lists"} or path.startswith("/lists/")
    if not is_api:
        return

    expected_key = config.API_KEY
    supplied_key = request.headers.get("X-API-Key", "")
    if len(expected_key) < 32:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="API key is not configured.")
    if not hmac.compare_digest(supplied_key, expected_key):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="A valid X-API-Key is required.")

    client_host = request.client.host if request.client else "unknown"
    if not rate_limiter.allow(client_host, config.RATE_LIMIT_PER_MIN):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Request rate limit exceeded.",
            headers={"Retry-After": "60"},
        )
