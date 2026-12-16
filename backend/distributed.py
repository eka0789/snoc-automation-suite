"""Distributed Redis primitives (sliding-window rate limiter & watchdog mutex lock) with safe local fallback."""

from __future__ import annotations

import logging
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Any, Optional

from fastapi import HTTPException, status

from backend.config import get_settings

logger = logging.getLogger("snoc_distributed")

_TEST_REDIS_CLIENT: Any = None
_LOCK_REGISTRY_MUTEX = threading.Lock()
_LOCAL_LOCKS: dict[str, threading.Lock] = {}


def set_redis_client_for_test(client: Any) -> None:
    """Inject a mock or test Redis client (pass None to restore default config-based resolution)."""
    global _TEST_REDIS_CLIENT
    _TEST_REDIS_CLIENT = client


def get_redis_client() -> Any | None:
    """Return a configured Redis client or None when Redis URL/package is unavailable."""
    if _TEST_REDIS_CLIENT is not None:
        return _TEST_REDIS_CLIENT

    settings = get_settings()
    redis_url = settings.snoc_redis_url.strip()
    if not redis_url:
        return None

    try:
        import redis  # lazy import so local dev without redis package still runs cleanly
    except ImportError:
        logger.warning("SNOC_REDIS_URL dikonfigurasi tetapi paket 'redis' belum terpasang; fallback ke mode lokal.")
        return None

    try:
        return redis.Redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=2, socket_timeout=2)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Gagal menginisialisasi Redis client (%s); fallback ke mode lokal.", exc)
        return None


class RedisBackedRateLimiter:
    """Multi-worker safe sliding-window rate limiter backed by Redis, with local fallback."""

    def __init__(self, key_prefix: str = "snoc:ratelimit:") -> None:
        self._prefix = key_prefix
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window_seconds: int = 60) -> None:
        """Enforce request count <= limit within sliding window_seconds."""
        client = get_redis_client()
        if client is not None:
            try:
                now_ms = int(time.time() * 1000)
                cutoff_ms = now_ms - (window_seconds * 1000)
                rkey = f"{self._prefix}{key}"
                member = f"{now_ms}:{secrets.token_hex(6)}"

                pipe = client.pipeline()
                pipe.zremrangebyscore(rkey, 0, cutoff_ms)
                pipe.zcard(rkey)
                pipe.zadd(rkey, {member: now_ms})
                pipe.expire(rkey, window_seconds + 5)
                results = pipe.execute()

                current_count = int(results[1])
                if current_count >= limit:
                    # Roll back speculative member addition when already over limit
                    try:
                        client.zrem(rkey, member)
                    except Exception:  # noqa: BLE001
                        pass
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Terlalu banyak percobaan. Silakan tunggu sebentar sebelum mencoba lagi.",
                    )
                return
            except HTTPException:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.warning("Redis rate limiter error (%s); fallback ke in-memory limiter.", exc)

        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Terlalu banyak percobaan. Silakan tunggu sebentar sebelum mencoba lagi.",
                )
            bucket.append(now)

    def reset(self) -> None:
        """Clear in-memory rate-limit counters (and test mock Redis state if applicable)."""
        with self._lock:
            self._hits.clear()


def _get_local_lock(name: str) -> threading.Lock:
    with _LOCK_REGISTRY_MUTEX:
        if name not in _LOCAL_LOCKS:
            _LOCAL_LOCKS[name] = threading.Lock()
        return _LOCAL_LOCKS[name]


def acquire_distributed_lock(name: str, ttl_seconds: int = 55) -> Optional[str]:
    """Acquire an exclusive non-blocking lock across workers; returns lock token or None if busy."""
    token = secrets.token_hex(16)
    client = get_redis_client()
    if client is not None:
        try:
            acquired = client.set(name, token, nx=True, ex=max(ttl_seconds, 5))
            return token if acquired else None
        except Exception as exc:  # noqa: BLE001
            logger.warning("Redis lock error (%s); fallback ke process-local lock.", exc)

    local_lock = _get_local_lock(name)
    if local_lock.acquire(blocking=False):
        return f"local:{token}"
    return None


def release_distributed_lock(name: str, token: Optional[str]) -> None:
    """Release a lock only if still held by the same owner token."""
    if not token:
        return
    if token.startswith("local:"):
        local_lock = _get_local_lock(name)
        if local_lock.locked():
            try:
                local_lock.release()
            except RuntimeError:
                pass
        return

    client = get_redis_client()
    if client is None:
        return
    try:
        current = client.get(name)
        if current == token:
            client.delete(name)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Gagal melepas Redis lock %s: %s", name, exc)


class DistributedLock:
    """Context manager wrapping acquire/release distributed lock safely."""

    def __init__(self, name: str, ttl_seconds: int = 55) -> None:
        self.name = name
        self.ttl_seconds = ttl_seconds
        self.token: Optional[str] = None
        self.acquired: bool = False

    def __enter__(self) -> "DistributedLock":
        self.token = acquire_distributed_lock(self.name, self.ttl_seconds)
        self.acquired = self.token is not None
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        release_distributed_lock(self.name, self.token)
