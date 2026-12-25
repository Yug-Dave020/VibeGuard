"""Redis-backed event store and Server-Sent Events (SSE) stream helpers."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import inspect
import json
import re
from collections.abc import AsyncIterator, Awaitable
from datetime import UTC, datetime
from typing import Any

from redis.asyncio import Redis

from shared.schemas.finding import ScanReport, ScanStatus

_VALID_JOB_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _is_valid_job_id(job_id: str) -> bool:
    return bool(_VALID_JOB_ID_RE.match(job_id))


def _archive_key(job_id: str, tenant_scope: str) -> str:
    tenant_digest = hash_tenant_scope(tenant_scope)
    return f"vibeguard:scan:{tenant_digest}:{job_id}:archive"


def normalize_cache_target(scan_type: str, target: str) -> str:
    cleaned = target.strip().lower().rstrip("/")
    if scan_type == "repo":
        cleaned = cleaned.removesuffix(".git")
    return cleaned


def hash_tenant_scope(tenant_scope: str) -> str:
    cleaned = tenant_scope.strip()
    if not cleaned:
        raise ValueError("tenant_scope must be non-empty.")
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:24]


def _cache_key(scan_type: str, target: str, tenant_scope: str) -> str:
    tenant_digest = hash_tenant_scope(tenant_scope)
    normalized = normalize_cache_target(scan_type, target)
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return f"vibeguard:cache:{tenant_digest}:{scan_type}:{digest}"


async def cache_completed_scan_job(
    redis: Redis,
    scan_type: str,
    target: str,
    job_id: str,
    *,
    tenant_scope: str,
    ttl_seconds: int = 3600,
) -> None:
    if ttl_seconds <= 0 or not tenant_scope.strip():
        return
    await redis.set(_cache_key(scan_type, target, tenant_scope), job_id, ex=ttl_seconds)


async def get_cached_scan_job(
    redis: Redis,
    scan_type: str,
    target: str,
    *,
    tenant_scope: str,
) -> str | None:
    if not tenant_scope.strip():
        return None
    cached_job_id = await redis.get(_cache_key(scan_type, target, tenant_scope))
    if not cached_job_id or not _is_valid_job_id(cached_job_id):
        return None
    # Fail closed: require matching tenant_scope metadata on the cached job before returning it.
    meta_raw = await redis.get(_meta_key(cached_job_id))
    if not meta_raw:
        return None
    try:
        meta_data = json.loads(meta_raw)
    except ValueError:
        return None
    recorded_scope = meta_data.get("tenant_scope")
    expected_scope = hash_tenant_scope(tenant_scope)
    if not isinstance(recorded_scope, str) or not hmac.compare_digest(recorded_scope, expected_scope):
        return None
    report_raw = await redis.get(_report_key(cached_job_id))
    if not report_raw:
        return None
    try:
        report_data = json.loads(report_raw)
    except ValueError:
        return None
    if report_data.get("status") != ScanStatus.COMPLETED.value:
        return None
    return cached_job_id


async def store_archive_payload(
    redis: Redis,
    job_id: str,
    archive_bytes: bytes,
    *,
    tenant_scope: str,
    ttl_seconds: int = 600,
) -> None:
    if not _is_valid_job_id(job_id) or not tenant_scope.strip():
        raise ValueError("Valid job_id and non-empty tenant_scope are required.")
    encoded = base64.b64encode(archive_bytes).decode("ascii")
    await redis.set(_archive_key(job_id, tenant_scope), encoded, ex=ttl_seconds)


async def consume_archive_payload(
    redis: Redis,
    job_id: str,
    *,
    tenant_scope: str,
) -> bytes | None:
    if not _is_valid_job_id(job_id) or not tenant_scope.strip():
        return None
    if not await verify_scan_access(redis, job_id, tenant_scope=tenant_scope):
        return None
    archive_key = _archive_key(job_id, tenant_scope)
    getdel = getattr(redis, "getdel", None)
    if callable(getdel):
        raw = await getdel(archive_key)
    else:
        raw = await redis.get(archive_key)
        await redis.delete(archive_key)
    if not raw:
        return None
    return base64.b64decode(raw)


async def verify_scan_access(
    redis: Redis,
    job_id: str,
    *,
    tenant_scope: str,
) -> bool:
    if not _is_valid_job_id(job_id) or not tenant_scope.strip():
        return False
    meta_raw = await redis.get(_meta_key(job_id))
    if not meta_raw:
        return False
    try:
        meta_data = json.loads(meta_raw)
    except ValueError:
        return False
    recorded_scope = meta_data.get("tenant_scope")
    if not isinstance(recorded_scope, str):
        return False
    return hmac.compare_digest(recorded_scope, hash_tenant_scope(tenant_scope))


def _meta_key(job_id: str) -> str:
    return f"vibeguard:scan:{job_id}:meta"


def _events_key(job_id: str) -> str:
    return f"vibeguard:scan:{job_id}:events"


def _report_key(job_id: str) -> str:
    return f"vibeguard:scan:{job_id}:report"


def _seq_key(job_id: str) -> str:
    return f"vibeguard:scan:{job_id}:seq"


def _pubsub_channel(job_id: str) -> str:
    return f"vibeguard:scan:{job_id}:pubsub"


def format_sse_frame(event_name: str, data: dict[str, Any], event_id: int | None = None) -> str:
    lines: list[str] = []
    if event_id is not None:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event_name}")
    lines.append(f"data: {json.dumps(data)}")
    return "\n".join(lines) + "\n\n"


async def init_scan_job(
    redis: Redis,
    job_id: str,
    target_url: str,
    ttl_seconds: int = 3600,
    *,
    tenant_scope: str | None = None,
) -> None:
    meta: dict[str, Any] = {
        "job_id": job_id,
        "target": target_url,
        "status": ScanStatus.PENDING.value,
        "created_at": datetime.now(UTC).isoformat(),
    }
    if tenant_scope and tenant_scope.strip():
        meta["tenant_scope"] = hash_tenant_scope(tenant_scope)
    await redis.set(_meta_key(job_id), json.dumps(meta), ex=ttl_seconds)
    await publish_scan_event(
        redis,
        job_id,
        event_name="progress",
        data={
            "job_id": job_id,
            "status": ScanStatus.PENDING.value,
            "step": "queued",
            "progress": 5,
            "message": f"Queued live URL security scan for {target_url}",
            "timestamp": datetime.now(UTC).isoformat(),
        },
        ttl_seconds=ttl_seconds,
    )


async def _resolve_redis(value: Awaitable[Any] | Any) -> Any:
    return await value if inspect.isawaitable(value) else value


async def publish_scan_event(
    redis: Redis,
    job_id: str,
    event_name: str,
    data: dict[str, Any],
    ttl_seconds: int = 3600,
) -> int:
    seq = int(await redis.incr(_seq_key(job_id)))
    envelope = json.dumps({"seq": seq, "event": event_name, "data": data})
    await _resolve_redis(redis.rpush(_events_key(job_id), envelope))
    await redis.expire(_events_key(job_id), ttl_seconds)
    await redis.expire(_seq_key(job_id), ttl_seconds)
    await redis.publish(_pubsub_channel(job_id), envelope)
    return seq


async def save_scan_report(
    redis: Redis,
    job_id: str,
    report: ScanReport,
    ttl_seconds: int = 3600,
) -> None:
    report_dict = report.model_dump(mode="json")
    await redis.set(_report_key(job_id), json.dumps(report_dict), ex=ttl_seconds)
    meta_raw = await redis.get(_meta_key(job_id))
    meta = json.loads(meta_raw) if meta_raw else {"job_id": job_id, "target": report.target}
    meta["status"] = report.status.value
    await redis.set(_meta_key(job_id), json.dumps(meta), ex=ttl_seconds)
    await publish_scan_event(
        redis,
        job_id,
        event_name="complete",
        data=report_dict,
        ttl_seconds=ttl_seconds,
    )


async def mark_scan_failed(
    redis: Redis,
    job_id: str,
    error_message: str,
    ttl_seconds: int = 3600,
) -> None:
    meta_raw = await redis.get(_meta_key(job_id))
    meta = json.loads(meta_raw) if meta_raw else {"job_id": job_id}
    meta["status"] = ScanStatus.FAILED.value
    meta["error"] = error_message
    await redis.set(_meta_key(job_id), json.dumps(meta), ex=ttl_seconds)
    await publish_scan_event(
        redis,
        job_id,
        event_name="error",
        data={
            "job_id": job_id,
            "status": ScanStatus.FAILED.value,
            "error": error_message,
            "timestamp": datetime.now(UTC).isoformat(),
        },
        ttl_seconds=ttl_seconds,
    )


async def get_scan_state(
    redis: Redis,
    job_id: str,
    *,
    tenant_scope: str | None = None,
) -> dict[str, Any] | None:
    if not _is_valid_job_id(job_id):
        return None
    meta_raw = await redis.get(_meta_key(job_id))
    if not meta_raw:
        return None
    meta: dict[str, Any] = json.loads(meta_raw)
    if tenant_scope is not None:
        recorded_scope = meta.get("tenant_scope")
        if not isinstance(recorded_scope, str) or not hmac.compare_digest(
            recorded_scope, hash_tenant_scope(tenant_scope)
        ):
            return None
    report_raw = await redis.get(_report_key(job_id))
    if report_raw:
        meta["report"] = json.loads(report_raw)
    return meta


async def stream_scan_events(
    redis: Redis,
    job_id: str,
    *,
    keepalive_seconds: float = 15.0,
) -> AsyncIterator[str]:
    """Replay persisted events then live-tail Redis Pub/Sub until complete or error."""
    pubsub = redis.pubsub()
    # Subscribe before reading the backlog so events emitted during replay are never lost.
    await pubsub.subscribe(_pubsub_channel(job_id))
    last_seq = 0
    terminal_events = {"complete", "error"}

    try:
        backlog: list[str] = await _resolve_redis(redis.lrange(_events_key(job_id), 0, -1))
        for raw_item in backlog:
            item = json.loads(raw_item)
            seq = int(item["seq"])
            if seq <= last_seq:
                continue
            last_seq = seq
            yield format_sse_frame(item["event"], item["data"], event_id=seq)
            if item["event"] in terminal_events:
                return

        while True:
            message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=keepalive_seconds)
            if message is None:
                yield ": keepalive\n\n"
                await asyncio.sleep(0)
                continue

            raw_data = message.get("data")
            if not isinstance(raw_data, (str, bytes)):
                continue
            item = json.loads(raw_data)
            seq = int(item["seq"])
            if seq <= last_seq:
                continue
            last_seq = seq
            yield format_sse_frame(item["event"], item["data"], event_id=seq)
            if item["event"] in terminal_events:
                return
    finally:
        await pubsub.unsubscribe(_pubsub_channel(job_id))
        await pubsub.aclose()
