from hashlib import sha256
from secrets import token_hex

from fastapi import HTTPException
from redis import Redis
from redis.exceptions import RedisError

from app.core.config import settings

_RATE_LIMIT_SCRIPT = """
local time = redis.call('TIME')
local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
local window = tonumber(ARGV[1])
local cutoff = now - window

redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now)
if redis.call('EXISTS', KEYS[1]) == 0 then
    redis.call('ZREM', KEYS[2], ARGV[4])
    if redis.call('ZCARD', KEYS[2]) >= tonumber(ARGV[3]) then
        return {-1, 60}
    end
end

redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', cutoff)
local count = redis.call('ZCARD', KEYS[1])
if count >= tonumber(ARGV[2]) then
    local oldest = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
    local retry_after = math.max(
        1,
        math.ceil((tonumber(oldest[2]) + window - now) / 1000)
    )
    return {0, retry_after}
end

redis.call('ZADD', KEYS[1], now, ARGV[5])
redis.call('PEXPIRE', KEYS[1], window)
redis.call('ZADD', KEYS[2], now + window, ARGV[4])
local latest_expiry = redis.call('ZREVRANGE', KEYS[2], 0, 0, 'WITHSCORES')
redis.call('PEXPIRE', KEYS[2], tonumber(latest_expiry[2]) - now)
return {1, 0}
"""

_redis_client = Redis.from_url(
    settings.RATE_LIMITER_REDIS_URL,
    socket_connect_timeout=2,
    socket_timeout=2,
)


class RedisRateLimiter:
    """Atomic sliding-window rate limiter shared by application workers."""

    def __init__(
        self,
        namespace: str,
        redis_client: Redis | None = None,
        max_keys: int = settings.RATE_LIMITER_MAX_KEYS,
    ) -> None:
        self._namespace = f"{settings.RATE_LIMITER_KEY_PREFIX}:{namespace}"
        self._active_keys = f"{self._namespace}:active-keys"
        self._redis = redis_client if redis_client is not None else _redis_client
        self._max_keys = max_keys

    def check(self, key: str, limit: int, window_seconds: int) -> None:
        if limit < 1 or window_seconds < 1:
            raise ValueError("Rate limit and window must be positive integers")

        key_hash = sha256(key.encode("utf-8")).hexdigest()
        try:
            status, retry_after = self._redis.eval(
                _RATE_LIMIT_SCRIPT,
                2,
                f"{self._namespace}:{key_hash}",
                self._active_keys,
                window_seconds * 1000,
                limit,
                self._max_keys,
                key_hash,
                token_hex(16),
            )
        except RedisError as exc:
            raise HTTPException(
                status_code=503,
                detail="Rate limiting is temporarily unavailable.",
                headers={"Retry-After": "1"},
            ) from exc

        if status == -1:
            raise HTTPException(
                status_code=503,
                detail="Rate limiter capacity reached. Try again later.",
                headers={"Retry-After": str(max(1, int(retry_after)))},
            )
        if status == 0:
            raise HTTPException(
                status_code=429,
                detail="Too many requests. Try again later.",
                headers={"Retry-After": str(max(1, int(retry_after)))},
            )

    def clear(self) -> None:
        for key in self._redis.scan_iter(match=f"{self._namespace}:*"):
            self._redis.delete(key)

    def clear_key(self, key: str) -> None:
        key_hash = sha256(key.encode("utf-8")).hexdigest()
        with self._redis.pipeline(transaction=True) as pipeline:
            pipeline.delete(f"{self._namespace}:{key_hash}")
            pipeline.zrem(self._active_keys, key_hash)
            pipeline.execute()


registration_rate_limiter = RedisRateLimiter("registration")
login_rate_limiter = RedisRateLimiter("login")
password_spray_rate_limiter = RedisRateLimiter("password-spray")
refresh_rate_limiter = RedisRateLimiter("refresh")
password_reset_rate_limiter = RedisRateLimiter("password-reset")
email_verification_rate_limiter = RedisRateLimiter("email-verification")
mfa_rate_limiter = RedisRateLimiter("mfa")
