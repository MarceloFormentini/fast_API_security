from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import pytest
from fastapi import HTTPException
from redis import Redis
from redis.exceptions import ConnectionError as RedisConnectionError

from app.core.config import settings
from app.core.rate_limiter import RedisRateLimiter


@pytest.fixture()
def redis_client():
    client = Redis.from_url(
        settings.RATE_LIMITER_REDIS_URL,
        socket_connect_timeout=2,
        socket_timeout=2,
    )
    try:
        client.ping()
        yield client
    finally:
        client.close()


@pytest.fixture()
def limiter(redis_client):
    rate_limiter = RedisRateLimiter(f"test:{uuid4().hex}", redis_client)
    yield rate_limiter
    rate_limiter.clear()


def test_rate_limit_is_atomic_across_limiter_instances(redis_client):
    workers = 20
    barrier = Barrier(workers)
    namespace = f"test-shared:{uuid4().hex}"
    limiter = RedisRateLimiter(namespace, redis_client)
    peer_limiter = RedisRateLimiter(namespace, redis_client)

    def attempt(index: int) -> str:
        barrier.wait(timeout=5)
        active_limiter = limiter if index % 2 == 0 else peer_limiter
        try:
            active_limiter.check("concurrent-key", limit=5, window_seconds=60)
        except HTTPException as error:
            return str(error.status_code)
        return "allowed"

    with ThreadPoolExecutor(max_workers=workers) as executor:
        results = list(executor.map(attempt, range(workers)))

    assert results.count("allowed") == 5
    assert results.count("429") == workers - 5
    limiter.clear()


def test_limiter_rejects_attempts_over_limit_and_returns_retry_after(limiter):
    limiter.check("test-key", limit=2, window_seconds=60)
    limiter.check("test-key", limit=2, window_seconds=60)

    with pytest.raises(HTTPException) as error:
        limiter.check("test-key", limit=2, window_seconds=60)

    assert error.value.status_code == 429
    assert int(error.value.headers["Retry-After"]) > 0


def test_limiter_tracks_keys_independently(limiter):
    limiter.check("first", limit=1, window_seconds=60)
    limiter.check("second", limit=1, window_seconds=60)

    with pytest.raises(HTTPException) as error:
        limiter.check("first", limit=1, window_seconds=60)

    assert error.value.status_code == 429


def test_limiter_sets_expiration_on_redis_key(limiter, redis_client):
    limiter.check("expires", limit=1, window_seconds=60)
    key = next(redis_client.scan_iter(match=f"{limiter._namespace}:*"))

    assert 0 < redis_client.pttl(key) <= 60_000


def test_limiter_can_clear_one_key_without_clearing_other_keys(limiter):
    limiter.check("successful", limit=1, window_seconds=60)
    limiter.check("other", limit=1, window_seconds=60)

    limiter.clear_key("successful")
    limiter.check("successful", limit=1, window_seconds=60)

    with pytest.raises(HTTPException) as error:
        limiter.check("other", limit=1, window_seconds=60)

    assert error.value.status_code == 429


def test_limiter_bounds_tracked_keys_without_resetting_active_limits(redis_client):
    limiter = RedisRateLimiter(
        f"test-capacity:{uuid4().hex}",
        redis_client,
        max_keys=1,
    )
    try:
        limiter.check("active", limit=1, window_seconds=60)

        with pytest.raises(HTTPException) as capacity_error:
            limiter.check("new", limit=1, window_seconds=60)
        with pytest.raises(HTTPException) as limit_error:
            limiter.check("active", limit=1, window_seconds=60)

        assert capacity_error.value.status_code == 503
        assert limit_error.value.status_code == 429
    finally:
        limiter.clear()


def test_redis_failure_rejects_request_without_disabling_rate_limit(
    limiter,
    monkeypatch,
):
    def raise_connection_error(*args, **kwargs):
        raise RedisConnectionError("Redis unavailable")

    monkeypatch.setattr(limiter._redis, "eval", raise_connection_error)

    with pytest.raises(HTTPException) as error:
        limiter.check("test-key", limit=1, window_seconds=60)

    assert error.value.status_code == 503
    assert error.value.headers["Retry-After"] == "1"


@pytest.mark.parametrize(
    ("limit", "window_seconds"),
    [(0, 60), (1, 0), (-1, 60), (1, -1)],
)
def test_limiter_rejects_non_positive_limits(limiter, limit, window_seconds):
    with pytest.raises(ValueError, match="must be positive integers"):
        limiter.check("test-key", limit=limit, window_seconds=window_seconds)
