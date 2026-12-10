"""Velocity counters and rate limits. Redis when REDIS_URL is set, otherwise a per-process dictionary.
Entries are kept for 24 hours; a count over a shorter window only looks at the newest entries."""
import time, uuid
from collections import defaultdict
from . import config

KEEP = 90000  # seconds an event is remembered (a little over 24 h)
_mem: dict[str, list[float]] = defaultdict(list)
_seen: dict[str, float] = {}
_redis = None
if config.REDIS_URL:
    import redis
    _redis = redis.Redis.from_url(config.REDIS_URL, decode_responses=True)


def count(key: str, window: int) -> int:
    now = time.time()
    if _redis:
        return _redis.zcount(key, now - window, "+inf")
    return sum(1 for t in _mem.get(key, ()) if now - t < window)


def add(key: str, ttl: int = KEEP):
    now = time.time()
    if _redis:
        pipe = _redis.pipeline()
        pipe.zadd(key, {uuid.uuid4().hex: now})
        pipe.zremrangebyscore(key, 0, now - KEEP)
        pipe.expire(key, ttl)
        pipe.execute()
    else:
        _mem[key] = [t for t in _mem[key] if now - t < KEEP] + [now]


def hit(key: str, limit: int, window: int) -> bool:
    """Record one hit and return True while the caller is still under the limit."""
    ok = count(key, window) < limit
    add(key, window)
    return ok


def first_time(key: str, ttl: int) -> bool:
    """True the first time a key is seen within ttl seconds (used to refuse replayed signed requests)."""
    now = time.time()
    if _redis:
        return bool(_redis.set(key, 1, nx=True, ex=ttl))
    for k in [k for k, exp in _seen.items() if exp < now]:
        _seen.pop(k, None)
    if key in _seen:
        return False
    _seen[key] = now + ttl
    return True
