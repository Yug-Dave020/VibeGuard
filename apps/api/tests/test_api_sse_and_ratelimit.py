"""Integration tests for POST /api/scans/url, SSE streaming, SSRF rejection, and rate limiting."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from app.main import app, get_arq_pool, get_redis, get_scan_store
from app.sse import save_scan_report

from shared.schemas.finding import (
    ScanReport,
    ScanStatus,
    SecurityAuditReport,
    SecurityGrade,
)


class _FakePubSub:
    def __init__(self) -> None:
        self.subscribed: list[str] = []

    async def subscribe(self, channel: str) -> None:
        self.subscribed.append(channel)

    async def get_message(self, ignore_subscribe_messages: bool = True, timeout: float = 1.0) -> None:
        _ = (ignore_subscribe_messages, timeout)

    async def unsubscribe(self, channel: str) -> None:
        if channel in self.subscribed:
            self.subscribed.remove(channel)

    async def aclose(self) -> None:
        return None


class FakeRedis:
    """Minimal async Redis test double supporting KV, lists, counters, pubsub, and token-bucket eval."""

    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.lists: dict[str, list[str]] = {}
        self.counters: dict[str, int] = {}
        self.buckets: dict[str, tuple[float, float]] = {}

    async def set(self, key: str, value: str, ex: int | None = None) -> None:
        _ = ex
        self.kv[key] = value

    async def get(self, key: str) -> str | None:
        return self.kv.get(key)

    async def delete(self, key: str) -> int:
        return 1 if self.kv.pop(key, None) is not None else 0

    async def getdel(self, key: str) -> str | None:
        return self.kv.pop(key, None)

    async def exists(self, key: str) -> int:
        return 1 if key in self.kv else 0

    async def incr(self, key: str) -> int:
        self.counters[key] = self.counters.get(key, 0) + 1
        return self.counters[key]

    async def rpush(self, key: str, value: str) -> int:
        self.lists.setdefault(key, []).append(value)
        return len(self.lists[key])

    async def lrange(self, key: str, start: int, end: int) -> list[str]:
        items = self.lists.get(key, [])
        if end == -1:
            return items[start:]
        return items[start : end + 1]

    async def expire(self, key: str, ttl: int) -> bool:
        _ = (key, ttl)
        return True

    async def publish(self, channel: str, message: str) -> int:
        _ = (channel, message)
        return 1

    def pubsub(self) -> _FakePubSub:
        return _FakePubSub()

    async def eval(self, script: str, numkeys: int, *keys_and_args: object) -> list[object]:
        _ = (script, numkeys)
        key = str(keys_and_args[0])
        capacity = float(keys_and_args[1])  # type: ignore[arg-type]
        refill = float(keys_and_args[2])  # type: ignore[arg-type]
        now = float(keys_and_args[3])  # type: ignore[arg-type]
        cost = float(keys_and_args[4])  # type: ignore[arg-type]

        tokens, last_ts = self.buckets.get(key, (capacity, now))
        elapsed = max(0.0, now - last_ts)
        tokens = min(capacity, tokens + elapsed * refill)
        if tokens >= cost:
            tokens -= cost
            allowed = 1
            retry_after = 0.0
        else:
            allowed = 0
            retry_after = (cost - tokens) / refill
        self.buckets[key] = (tokens, now)
        return [allowed, int(tokens), str(retry_after)]


class FakeArqPool:
    def __init__(self) -> None:
        self.enqueued: list[tuple[str, tuple[Any, ...]]] = []

    async def enqueue_job(self, function_name: str, *args: Any) -> None:
        self.enqueued.append((function_name, args))


class _NoopScanStore:
    async def ensure_schema(self) -> bool:
        return True

    async def create_scan(self, **_kwargs: Any) -> None:
        return None

    async def mark_completed(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    async def mark_failed(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    async def list_user_scans(self, *_args: Any, **_kwargs: Any) -> list[Any]:
        return []

    async def get_scan_for_user(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    async def close(self) -> None:
        return None


@pytest.mark.asyncio
async def test_enqueue_ssrf_block_rate_limit_and_sse_stream(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_redis = FakeRedis()
    fake_arq = FakeArqPool()

    async def _fake_validate(raw_url: str) -> Any:
        from security.ssrf import validate_and_resolve_url

        async def _resolver(hostname: str, port: int) -> list[str]:
            _ = port
            if hostname == "example.com":
                return ["93.184.216.34"]
            return ["127.0.0.1"]

        return await validate_and_resolve_url(raw_url, resolver=_resolver)

    monkeypatch.setattr("app.main.validate_and_resolve_url", _fake_validate)
    monkeypatch.setattr("app.main.url_rate_limiter.capacity", 2)
    monkeypatch.setattr("app.main.url_rate_limiter.refill_per_sec", 0.001)

    app.dependency_overrides[get_redis] = lambda: fake_redis
    app.dependency_overrides[get_arq_pool] = lambda: fake_arq
    app.dependency_overrides[get_scan_store] = lambda: _NoopScanStore()

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Blocked SSRF target is rejected immediately with 400.
            blocked = await client.post("/api/scans/url", json={"url": "http://169.254.169.254/latest/meta-data/"})
            assert blocked.status_code == 400
            assert "Blocked IP" in blocked.json()["detail"]

            # 2. Valid public URL is enqueued and returns 202 with stream_url.
            accepted = await client.post("/api/scans/url", json={"url": "https://example.com"})
            assert accepted.status_code == 202
            body = accepted.json()
            job_id = body["job_id"]
            assert body["stream_url"] == f"/api/scans/{job_id}/stream"
            assert len(fake_arq.enqueued) == 1
            assert fake_arq.enqueued[0][0] == "run_url_scan_job"

            # 3. Third request from same IP hits the token-bucket 429 rate limit.
            throttled = await client.post("/api/scans/url", json={"url": "https://example.com"})
            assert throttled.status_code == 429
            assert "Retry-After" in throttled.headers

            # 4. Simulate worker saving final ScanReport and verify SSE stream replays progress + complete JSON.
            report = ScanReport(
                scan_id=job_id,
                target="https://example.com",
                status=ScanStatus.COMPLETED,
                security_audit=SecurityAuditReport(
                    overall_risk_score=10.0,
                    security_score=90.0,
                    grade=SecurityGrade.A,
                    summary="Grade A (90/100)",
                    findings=[],
                ),
            )
            await save_scan_report(fake_redis, job_id, report)  # type: ignore[arg-type]

            sse_resp = await client.get(f"/api/scans/{job_id}/stream")
            assert sse_resp.status_code == 200
            assert sse_resp.headers["content-type"].startswith("text/event-stream")
            text = sse_resp.text
            assert "event: progress" in text
            assert "event: complete" in text

            complete_chunk = text.split("event: complete\ndata: ")[1].split("\n\n")[0]
            streamed_report = json.loads(complete_chunk)
            assert streamed_report["scan_id"] == job_id
            assert streamed_report["security_audit"]["grade"] == "A"
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_repo_rate_limiting_caching_and_force_rescan(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.sse import (
        cache_completed_scan_job,
        consume_archive_payload,
        init_scan_job,
        store_archive_payload,
    )
    from app.worker import WorkerSettings

    # Verify ARQ WorkerSettings enforces an explicit hard timeout on run_repo_scan_job.
    repo_fn = next(fn for fn in WorkerSettings.functions if fn.coroutine.__name__ == "run_repo_scan_job")
    assert repo_fn.timeout_s is not None and repo_fn.timeout_s > 0

    fake_redis = FakeRedis()
    fake_arq = FakeArqPool()

    monkeypatch.setattr("app.main.repo_rate_limiter.capacity", 4)
    monkeypatch.setattr("app.main.repo_rate_limiter.refill_per_sec", 4.0 / 3600.0)
    monkeypatch.setattr("app.main.settings.trust_proxy_headers", False)

    app.dependency_overrides[get_redis] = lambda: fake_redis
    app.dependency_overrides[get_arq_pool] = lambda: fake_arq
    app.dependency_overrides[get_scan_store] = lambda: _NoopScanStore()

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. First repo scan enqueues a new worker job.
            first = await client.post("/api/scans/repo", data={"repo_url": "https://github.com/vercel/next.js"})
            assert first.status_code == 202
            first_body = first.json()
            assert first_body["cached"] is False
            first_job_id = first_body["job_id"]
            assert len(fake_arq.enqueued) == 1

            # Simulate worker finishing and populating Redis cache.
            report = ScanReport(
                scan_id=first_job_id,
                target="https://github.com/vercel/next.js",
                status=ScanStatus.COMPLETED,
                security_audit=SecurityAuditReport(
                    overall_risk_score=10.0,
                    security_score=90.0,
                    grade=SecurityGrade.A,
                    summary="Grade A",
                    findings=[],
                ),
            )
            await save_scan_report(fake_redis, first_job_id, report)  # type: ignore[arg-type]
            await cache_completed_scan_job(
                fake_redis,  # type: ignore[arg-type]
                "repo",
                "https://github.com/vercel/next.js.git",
                first_job_id,
                tenant_scope="ip:127.0.0.1",
                ttl_seconds=3600,
            )

            # 2. Second scan of same normalized repo from same caller hits Redis cache.
            second = await client.post("/api/scans/repo", data={"repo_url": "https://github.com/vercel/next.js/"})
            assert second.status_code == 202
            second_body = second.json()
            assert second_body["cached"] is True
            assert second_body["job_id"] == first_job_id
            assert second_body["status"] == "COMPLETED"
            assert len(fake_arq.enqueued) == 1

            # 2b. With trust_proxy_headers=False (default), spoofed X-Forwarded-For cannot change scope.
            spoofed = await client.post(
                "/api/scans/repo",
                data={"repo_url": "https://github.com/vercel/next.js/"},
                headers={"X-Forwarded-For": "203.0.113.99"},
            )
            assert spoofed.status_code == 202
            assert spoofed.json()["cached"] is True
            assert len(fake_arq.enqueued) == 1

            # 2c. Behind a trusted proxy, a distinct tenant IP is strictly isolated (no cache leak or IDOR).
            monkeypatch.setattr("app.main.settings.trust_proxy_headers", True)
            other_tenant = await client.post(
                "/api/scans/repo",
                data={"repo_url": "https://github.com/vercel/next.js/"},
                headers={"X-Forwarded-For": "203.0.113.99"},
            )
            assert other_tenant.status_code == 202
            other_body = other_tenant.json()
            assert other_body["cached"] is False
            assert other_body["job_id"] != first_job_id
            assert len(fake_arq.enqueued) == 2

            cross_tenant_get = await client.get(
                f"/api/scans/{first_job_id}",
                headers={"X-Forwarded-For": "203.0.113.99"},
            )
            assert cross_tenant_get.status_code == 404

            # Verify archive payload consumption is strictly tenant-scoped and atomic.
            await init_scan_job(fake_redis, "arch-job-1", "zip://a.zip", tenant_scope="ip:127.0.0.1")  # type: ignore[arg-type]
            await store_archive_payload(
                fake_redis,  # type: ignore[arg-type]
                "arch-job-1",
                b"PK\x03\x04demo",
                tenant_scope="ip:127.0.0.1",
            )
            assert (
                await consume_archive_payload(fake_redis, "arch-job-1", tenant_scope="ip:203.0.113.99")  # type: ignore[arg-type]
                is None
            )
            assert (
                await consume_archive_payload(fake_redis, "arch-job-1", tenant_scope="ip:127.0.0.1")  # type: ignore[arg-type]
                == b"PK\x03\x04demo"
            )
            assert (
                await consume_archive_payload(fake_redis, "arch-job-1", tenant_scope="ip:127.0.0.1")  # type: ignore[arg-type]
                is None
            )

            monkeypatch.setattr("app.main.settings.trust_proxy_headers", False)

            # 3. force_rescan=true bypasses cache and enqueues a fresh worker job.
            forced = await client.post(
                "/api/scans/repo",
                data={"repo_url": "https://github.com/vercel/next.js", "force_rescan": "true"},
            )
            assert forced.status_code == 202
            forced_body = forced.json()
            assert forced_body["cached"] is False
            assert forced_body["job_id"] != first_job_id
            assert len(fake_arq.enqueued) == 3

            # 4. Fifth request from same IP exceeds repo hourly limit -> 429 + Retry-After.
            throttled = await client.post("/api/scans/repo", data={"repo_url": "https://github.com/vercel/next.js"})
            assert throttled.status_code == 429
            assert "Retry-After" in throttled.headers
            assert "Rate limit exceeded" in throttled.json()["detail"]
    finally:
        app.dependency_overrides.clear()


def test_settings_accepts_neon_and_upstash_tls_urls() -> None:
    from app.config import Settings
    from arq.connections import RedisSettings

    cfg = Settings(
        database_url="postgresql://neondb_owner:pass@ep-demo.us-east-2.aws.neon.tech/neondb?sslmode=require&channel_binding=require",
        redis_url="rediss://default:token@us1-demo.upstash.io:6379",
    )
    assert cfg.database_url == (
        "postgresql+asyncpg://neondb_owner:pass@ep-demo.us-east-2.aws.neon.tech/neondb?ssl=require"
    )
    assert cfg.redis_url == "rediss://default:token@us1-demo.upstash.io:6379"

    arq_redis = RedisSettings.from_dsn(cfg.redis_url)
    assert arq_redis.ssl is True
    assert arq_redis.host == "us1-demo.upstash.io"

    cfg_direct = Settings(
        database_url="postgresql+asyncpg://user:pass@db.neon.tech/app?ssl=require",
        redis_url="redis://localhost:6379/0",
    )
    assert cfg_direct.database_url == "postgresql+asyncpg://user:pass@db.neon.tech/app?ssl=require"
