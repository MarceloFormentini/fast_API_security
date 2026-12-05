from collections import deque
from hashlib import sha256
from threading import Lock
from time import monotonic

from fastapi import HTTPException

from app.core.config import settings


class InMemoryRateLimiter:
    """Atomic per-process limiter; bounded and suitable for a single worker."""

    def __init__(self, max_keys: int = 10000) -> None:
        self._attempts: dict[str, deque[tuple[float, int]]] = {}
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

            cutoff = now - window_seconds
            attempts = self._attempts.get(key_hash)
            while attempts and attempts[0][0] <= cutoff:
                attempts.popleft()
            if not attempts:
                self._attempts.pop(key_hash, None)
                attempts = None

            if attempts is None:
                if len(self._attempts) >= self._max_keys:
                    raise HTTPException(
                        status_code=503,
                        detail="Rate limiter capacity reached. Try again later.",
                        headers={"Retry-After": "60"},
                    )
                attempts = deque()
                self._attempts[key_hash] = attempts

            if len(attempts) >= limit:
                retry_after = max(
                    1,
                    int(window_seconds - (now - attempts[0][0])),
                )
                raise HTTPException(
                    status_code=429,
                    detail="Too many requests. Try again later.",
                    headers={"Retry-After": str(retry_after)},
                )

            attempts.append((now, window_seconds))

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
            while attempts and now - attempts[0][0] >= attempts[0][1]:
                attempts.popleft()
            if not attempts:
                del self._attempts[key]



registration_rate_limiter = InMemoryRateLimiter(settings.RATE_LIMITER_MAX_KEYS)
login_rate_limiter = InMemoryRateLimiter(settings.RATE_LIMITER_MAX_KEYS)
password_spray_rate_limiter = InMemoryRateLimiter(settings.RATE_LIMITER_MAX_KEYS)
refresh_rate_limiter = InMemoryRateLimiter(settings.RATE_LIMITER_MAX_KEYS)
password_reset_rate_limiter = InMemoryRateLimiter(settings.RATE_LIMITER_MAX_KEYS)
email_verification_rate_limiter = InMemoryRateLimiter(settings.RATE_LIMITER_MAX_KEYS)
mfa_rate_limiter = InMemoryRateLimiter(settings.RATE_LIMITER_MAX_KEYS)
