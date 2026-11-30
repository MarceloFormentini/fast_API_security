from collections import deque
from hashlib import sha256
from threading import Lock
from time import monotonic

from fastapi import HTTPException


class InMemoryRateLimiter:
    """Atomic per-process limiter; use a shared store when running multiple workers."""

    def __init__(self) -> None:
        self._attempts: dict[str, deque[float]] = {}
        self._lock = Lock()
        self._next_cleanup = 0.0

    def check(self, key: str, limit: int, window_seconds: int) -> None:
        now = monotonic()
        key_hash = sha256(key.encode("utf-8")).hexdigest()

        with self._lock:
            if now >= self._next_cleanup:
                self._cleanup(now)
                self._next_cleanup = now + 60

            attempts = self._attempts.setdefault(key_hash, deque())
            cutoff = now - window_seconds
            while attempts and attempts[0] <= cutoff:
                attempts.popleft()

            if len(attempts) >= limit:
                retry_after = max(1, int(window_seconds - (now - attempts[0])))
                raise HTTPException(
                    status_code=429,
                    detail="Too many requests. Try again later.",
                    headers={"Retry-After": str(retry_after)},
                )

            attempts.append(now)

    def clear(self) -> None:
        with self._lock:
            self._attempts.clear()
            self._next_cleanup = 0.0

    def _cleanup(self, now: float) -> None:
        for key, attempts in list(self._attempts.items()):
            while attempts and now - attempts[0] > 3600:
                attempts.popleft()
            if not attempts:
                del self._attempts[key]


registration_rate_limiter = InMemoryRateLimiter()
login_rate_limiter = InMemoryRateLimiter()
