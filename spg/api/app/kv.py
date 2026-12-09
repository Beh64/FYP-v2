"""Velocity counters and rate limits. Redis when REDIS_URL is set, otherwise a per-process dictionary."""
import time, uuid
from collections import defaultdict
from . import config

_mem: dict[str, list[float]] = defaultdict(list)
_redis = None
if config.REDIS_URL:
    import redis
    _redis = redis.Redis.from_url(config.REDIS_URL, decode_responses=True)


def count(key: str, window: int) -> int:
    now = time.time()
    if _redis:
        _redis.zremrangebyscore(key, 0, now - window)
        return _redis.zcard(key)
    _mem[key] = [t for t in _mem[key] if now - t < window]
    return len(_mem[key])


def add(key: str, ttl: int = 90000):
    now = time.time()
    if _redis:
        _redis.zadd(key, {uuid.uuid4().hex: now})
        _redis.expire(key, ttl)
    else:
        _mem[key].append(now)


def hit(key: str, limit: int, window: int) -> bool:
    """Record one hit and return True while the caller is still under the limit."""
    ok = count(key, window) < limit
    add(key, window)
    return ok
