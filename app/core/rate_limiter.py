from collections import deque
from hashlib import sha256
from threading import Lock
from time import monotonic

from fastapi import HTTPException

from app.core.config import settings


class InMemoryRateLimiter:
    """Atomic per-process limiter; bounded and suitable for a single worker."""

    def __init__(self, max_keys: int = 10000) -> None:
        self._attempts: dict[str, deque[float]] = {}
        self._lock = Lock()
        self._next_cleanup = 0.0
        self._max_keys = max_keys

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
            if not attempts:
                del self._attempts[key_hash]
                attempts = deque()
                self._attempts[key_hash] = attempts

            if len(attempts) >= limit:
                retry_after = max(1, int(window_seconds - (now - attempts[0])))
                raise HTTPException(
                    status_code=429,
                    detail="Too many requests. Try again later.",
                    headers={"Retry-After": str(retry_after)},
                )

            attempts.append(now)
            if len(self._attempts) > self._max_keys:
                oldest_key = next(iter(self._attempts))
                del self._attempts[oldest_key]

    def clear(self) -> None:
        with self._lock:
            self._attempts.clear()
            self._next_cleanup = 0.0

    def clear_key(self, key: str) -> None:
        key_hash = sha256(key.encode("utf-8")).hexdigest()
        with self._lock:
            self._attempts.pop(key_hash, None)

    def _cleanup(self, now: float) -> None:
        for key, attempts in list(self._attempts.items()):
            while attempts and now - attempts[0] > 3600:
                attempts.popleft()
            if not attempts:
                del self._attempts[key]



registration_rate_limiter = InMemoryRateLimiter(settings.RATE_LIMITER_MAX_KEYS)
login_rate_limiter = InMemoryRateLimiter(settings.RATE_LIMITER_MAX_KEYS)
password_spray_rate_limiter = InMemoryRateLimiter(settings.RATE_LIMITER_MAX_KEYS)
refresh_rate_limiter = InMemoryRateLimiter(settings.RATE_LIMITER_MAX_KEYS)
password_reset_rate_limiter = InMemoryRateLimiter(settings.RATE_LIMITER_MAX_KEYS)
