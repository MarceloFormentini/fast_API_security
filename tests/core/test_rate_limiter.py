from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from fastapi import HTTPException

from app.core.rate_limiter import InMemoryRateLimiter


def test_rate_limit_is_atomic_under_concurrent_attempts():
    limiter = InMemoryRateLimiter()
    workers = 20
    barrier = Barrier(workers)

    def attempt() -> str:
        barrier.wait(timeout=5)
        try:
            limiter.check("concurrent-key", limit=5, window_seconds=60)
        except HTTPException as error:
            return str(error.status_code)
        return "allowed"

    with ThreadPoolExecutor(max_workers=workers) as executor:
        results = list(executor.map(lambda _: attempt(), range(workers)))

    assert results.count("allowed") == 5
    assert results.count("429") == workers - 5


def test_limiter_rejects_attempts_over_limit():
    limiter = InMemoryRateLimiter()
    limiter.check("test-key", limit=2, window_seconds=60)
    limiter.check("test-key", limit=2, window_seconds=60)

    with pytest.raises(HTTPException) as error:
        limiter.check("test-key", limit=2, window_seconds=60)

    assert error.value.status_code == 429
    assert int(error.value.headers["Retry-After"]) > 0


def test_limiter_tracks_keys_independently_and_can_be_cleared():
    limiter = InMemoryRateLimiter()
    limiter.check("first", limit=1, window_seconds=60)
    limiter.check("second", limit=1, window_seconds=60)

    with pytest.raises(HTTPException):
        limiter.check("first", limit=1, window_seconds=60)

    limiter.clear()
    limiter.check("first", limit=1, window_seconds=60)


def test_limiter_expires_old_attempts(monkeypatch):
    import app.core.rate_limiter as rate_limiter_module

    now = [100.0]
    monkeypatch.setattr(rate_limiter_module, "monotonic", lambda: now[0])
    limiter = InMemoryRateLimiter()
    limiter.check("test-key", limit=1, window_seconds=10)

    now[0] += 11
    limiter.check("test-key", limit=1, window_seconds=10)


def test_periodic_cleanup_removes_expired_keys(monkeypatch):
    import app.core.rate_limiter as rate_limiter_module

    now = [100.0]
    monkeypatch.setattr(rate_limiter_module, "monotonic", lambda: now[0])
    limiter = InMemoryRateLimiter()
    limiter.check("expired-key", limit=1, window_seconds=3600)
    limiter.check("another-expired-key", limit=1, window_seconds=3600)
    assert limiter._attempts

    now[0] += 3601
    limiter.check("new-key", limit=1, window_seconds=60)

    assert len(limiter._attempts) == 1


def test_limiter_bounds_the_number_of_tracked_keys():
    limiter = InMemoryRateLimiter(max_keys=2)
    limiter.check("first", limit=100, window_seconds=60)
    limiter.check("second", limit=100, window_seconds=60)

    with pytest.raises(HTTPException) as error:
        limiter.check("third", limit=100, window_seconds=60)

    assert len(limiter._attempts) == 2
    assert error.value.status_code == 503


def test_capacity_does_not_reset_an_active_rate_limit():
    limiter = InMemoryRateLimiter(max_keys=1)
    limiter.check("active", limit=1, window_seconds=60)

    with pytest.raises(HTTPException) as capacity_error:
        limiter.check("new", limit=1, window_seconds=60)
    with pytest.raises(HTTPException) as limit_error:
        limiter.check("active", limit=1, window_seconds=60)

    assert capacity_error.value.status_code == 503
    assert limit_error.value.status_code == 429


def test_periodic_cleanup_preserves_attempts_with_long_windows(monkeypatch):
    import app.core.rate_limiter as rate_limiter_module

    now = [100.0]
    monkeypatch.setattr(rate_limiter_module, "monotonic", lambda: now[0])
    limiter = InMemoryRateLimiter()
    limiter.check("long-window", limit=1, window_seconds=7200)

    now[0] += 3601
    limiter.check("another-key", limit=1, window_seconds=60)

    assert len(limiter._attempts) == 2


def test_limiter_can_clear_one_key_without_clearing_other_keys():
    limiter = InMemoryRateLimiter()
    limiter.check("successful", limit=100, window_seconds=60)
    limiter.check("other", limit=100, window_seconds=60)

    limiter.clear_key("successful")

    assert len(limiter._attempts) == 1
