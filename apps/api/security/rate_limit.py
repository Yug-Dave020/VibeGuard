"""Redis-backed atomic token-bucket rate limiter keyed by client IP."""

from __future__ import annotations

import inspect
import math
import time
from collections.abc import Awaitable
from dataclasses import dataclass
from typing import Any, Protocol

from fastapi import Request


class RedisEvalClient(Protocol):
    def eval(self, script: str, numkeys: int, *keys_and_args: str) -> Awaitable[Any] | Any: ...


_TOKEN_BUCKET_LUA = """
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refill_per_sec = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local cost = tonumber(ARGV[4])
local ttl = tonumber(ARGV[5])

local data = redis.call("HMGET", key, "tokens", "ts")
local tokens = tonumber(data[1])
local last_ts = tonumber(data[2])

if tokens == nil or last_ts == nil then
    tokens = capacity
    last_ts = now
else
    local elapsed = math.max(0, now - last_ts)
    tokens = math.min(capacity, tokens + (elapsed * refill_per_sec))
end

local allowed = 0
local retry_after = 0

if tokens >= cost then
    tokens = tokens - cost
    allowed = 1
else
    retry_after = (cost - tokens) / refill_per_sec
end

redis.call("HSET", key, "tokens", tokens, "ts", now)
redis.call("EXPIRE", key, ttl)

return {allowed, math.floor(tokens), tostring(retry_after)}
"""


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after: int


class RedisTokenBucketLimiter:
    """Per-IP token-bucket limiter using an atomic Redis Lua script."""

    def __init__(
        self,
        capacity: int = 10,
        refill_per_sec: float = 10.0 / 60.0,
        key_prefix: str = "vibeguard:ratelimit",
    ) -> None:
        self.capacity = capacity
        self.refill_per_sec = refill_per_sec
        self.key_prefix = key_prefix

    async def consume(
        self,
        redis_client: RedisEvalClient,
        identifier: str,
        cost: int = 1,
    ) -> RateLimitResult:
        now = time.time()
        ttl = max(60, math.ceil(self.capacity / self.refill_per_sec) * 2)
        key = f"{self.key_prefix}:{identifier}"
        result = redis_client.eval(
            _TOKEN_BUCKET_LUA,
            1,
            key,
            str(self.capacity),
            str(self.refill_per_sec),
            str(now),
            str(cost),
            str(ttl),
        )
        raw = await result if inspect.isawaitable(result) else result
        allowed_int, remaining_int, retry_str = raw  # type: ignore[misc]
        retry_after = max(1, math.ceil(float(retry_str))) if not int(allowed_int) else 0
        return RateLimitResult(
            allowed=bool(int(allowed_int)),
            limit=self.capacity,
            remaining=max(0, int(remaining_int)),
            retry_after=retry_after,
        )


def extract_client_ip(request: Request, *, trust_proxy_headers: bool = False) -> str:
    """Resolve caller IP from socket peer address, or X-Forwarded-For only when behind a trusted proxy."""
    if trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            first_hop = forwarded.split(",")[0].strip()
            if first_hop:
                return first_hop
    if request.client and request.client.host:
        return request.client.host
    return "unknown"
