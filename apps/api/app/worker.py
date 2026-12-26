"""ARQ background worker entrypoint for VibeGuard scan orchestration."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any, ClassVar

import httpx
from arq import func
from arq.connections import RedisSettings
from redis.asyncio import Redis
from scanner_static.ingest import IngestionError
from scanner_static.main import run_repo_static_scan
from security.ssrf import SSRFBlockedError

from app.config import settings
from app.db import PostgresScanStore, ScanHistoryStore
from app.scanner.url_scanner import run_live_url_scan
from app.sse import (
    cache_completed_scan_job,
    consume_archive_payload,
    mark_scan_failed,
    publish_scan_event,
    save_scan_report,
)
from shared.schemas.finding import ScanStatus


async def _persist_failed(ctx: dict[str, Any], job_id: str, msg: str) -> None:
    store: ScanHistoryStore | None = ctx.get("scan_store")
    if store is not None:
        await store.mark_failed(job_id, msg)


async def run_url_scan_job(
    ctx: dict[str, Any],
    job_id: str,
    target_url: str,
    tenant_scope: str | None = None,
) -> dict[str, Any]:
    """Execute Mode A Live URL Scan and publish SSE progress + final ScanReport to Redis."""
    redis: Redis = ctx["redis"]
    ttl = settings.scan_ttl_seconds
    # Reserve 5s margin below ARQ's hard job_timeout so stalled jobs emit a clean SSE error.
    inner_timeout = max(15, settings.worker_url_job_timeout_seconds - 5)

    async def _on_progress(step: str, progress: int, message: str) -> None:
        await publish_scan_event(
            redis,
            job_id,
            event_name="progress",
            data={
                "job_id": job_id,
                "status": ScanStatus.RUNNING.value,
                "step": step,
                "progress": progress,
                "message": message,
                "timestamp": datetime.now(UTC).isoformat(),
            },
            ttl_seconds=ttl,
        )

    try:
        report = await asyncio.wait_for(
            run_live_url_scan(target_url, scan_id=job_id, on_progress=_on_progress),
            timeout=inner_timeout,
        )
    except TimeoutError:
        msg = f"Live URL scan timed out after {inner_timeout}s."
        await mark_scan_failed(redis, job_id, msg, ttl_seconds=ttl)
        await _persist_failed(ctx, job_id, msg)
        return {"job_id": job_id, "status": ScanStatus.FAILED.value, "error": msg}
    except SSRFBlockedError as exc:
        msg = f"SSRF Guard blocked target: {exc}"
        await mark_scan_failed(redis, job_id, msg, ttl_seconds=ttl)
        await _persist_failed(ctx, job_id, msg)
        return {"job_id": job_id, "status": ScanStatus.FAILED.value, "error": str(exc)}
    except httpx.HTTPError as exc:
        msg = f"Target request failed: {exc}"
        await mark_scan_failed(redis, job_id, msg, ttl_seconds=ttl)
        await _persist_failed(ctx, job_id, msg)
        return {"job_id": job_id, "status": ScanStatus.FAILED.value, "error": str(exc)}
    # Ensure any unexpected worker failure emits a terminal SSE error so clients do not hang.
    except Exception as exc:  # noqa: BLE001
        msg = f"Unexpected scan error: {exc}"
        await mark_scan_failed(redis, job_id, msg, ttl_seconds=ttl)
        await _persist_failed(ctx, job_id, msg)
        return {"job_id": job_id, "status": ScanStatus.FAILED.value, "error": str(exc)}

    await save_scan_report(redis, job_id, report, ttl_seconds=ttl)
    store: ScanHistoryStore | None = ctx.get("scan_store")
    if store is not None:
        await store.mark_completed(job_id, report)
    if tenant_scope:
        await cache_completed_scan_job(
            redis,
            "url",
            target_url,
            job_id,
            tenant_scope=tenant_scope,
            ttl_seconds=settings.scan_cache_ttl_seconds,
        )
    return {
        "job_id": job_id,
        "status": report.status.value,
        "grade": report.security_audit.grade.value if report.security_audit.grade else None,
        "findings": len(report.security_audit.findings),
    }


async def run_repo_scan_job(
    ctx: dict[str, Any],
    job_id: str,
    target_label: str,
    repo_url: str | None = None,
    has_archive: bool = False,
    tenant_scope: str | None = None,
) -> dict[str, Any]:
    """Execute Mode B Static Repo/ZIP Scan in an isolated read-only sandbox with hard timeout."""
    redis: Redis = ctx["redis"]
    ttl = settings.scan_ttl_seconds
    inner_timeout = max(20, settings.worker_repo_job_timeout_seconds - 5)

    async def _on_progress(step: str, progress: int, message: str) -> None:
        await publish_scan_event(
            redis,
            job_id,
            event_name="progress",
            data={
                "job_id": job_id,
                "status": ScanStatus.RUNNING.value,
                "step": step,
                "progress": progress,
                "message": message,
                "timestamp": datetime.now(UTC).isoformat(),
            },
            ttl_seconds=ttl,
        )

    archive_bytes: bytes | None = None
    if has_archive:
        archive_bytes = (
            await consume_archive_payload(redis, job_id, tenant_scope=tenant_scope)
            if tenant_scope
            else None
        )
        if not archive_bytes:
            msg = "Uploaded archive payload expired or was missing before worker execution."
            await mark_scan_failed(redis, job_id, msg, ttl_seconds=ttl)
            await _persist_failed(ctx, job_id, msg)
            return {"job_id": job_id, "status": ScanStatus.FAILED.value, "error": msg}

    try:
        report = await asyncio.wait_for(
            run_repo_static_scan(
                scan_id=job_id,
                target_label=target_label,
                repo_url=repo_url,
                archive_bytes=archive_bytes,
                on_progress=_on_progress,
            ),
            timeout=inner_timeout,
        )
    except TimeoutError:
        msg = f"Repository scan timed out after {inner_timeout}s."
        await mark_scan_failed(redis, job_id, msg, ttl_seconds=ttl)
        await _persist_failed(ctx, job_id, msg)
        return {"job_id": job_id, "status": ScanStatus.FAILED.value, "error": msg}
    except IngestionError as exc:
        msg = f"Repository ingestion rejected: {exc}"
        await mark_scan_failed(redis, job_id, msg, ttl_seconds=ttl)
        await _persist_failed(ctx, job_id, msg)
        return {"job_id": job_id, "status": ScanStatus.FAILED.value, "error": str(exc)}
    # Ensure any unexpected worker failure emits a terminal SSE error so clients do not hang.
    except Exception as exc:  # noqa: BLE001
        msg = f"Unexpected static scan error: {exc}"
        await mark_scan_failed(redis, job_id, msg, ttl_seconds=ttl)
        await _persist_failed(ctx, job_id, msg)
        return {"job_id": job_id, "status": ScanStatus.FAILED.value, "error": str(exc)}

    await save_scan_report(redis, job_id, report, ttl_seconds=ttl)
    store: ScanHistoryStore | None = ctx.get("scan_store")
    if store is not None:
        await store.mark_completed(job_id, report)
    if repo_url and tenant_scope:
        await cache_completed_scan_job(
            redis,
            "repo",
            repo_url,
            job_id,
            tenant_scope=tenant_scope,
            ttl_seconds=settings.scan_cache_ttl_seconds,
        )
    return {
        "job_id": job_id,
        "status": report.status.value,
        "grade": report.security_audit.grade.value if report.security_audit.grade else None,
        "findings": len(report.security_audit.findings),
    }


async def startup(ctx: dict[str, Any]) -> None:
    ctx["app_env"] = settings.app_env
    ctx["redis"] = Redis.from_url(
        settings.redis_url,
        decode_responses=True,
        health_check_interval=30,
        retry_on_timeout=True,
    )
    scan_store = PostgresScanStore(settings.database_url)
    await scan_store.ensure_schema()
    ctx["scan_store"] = scan_store


async def shutdown(ctx: dict[str, Any]) -> None:
    scan_store: ScanHistoryStore | None = ctx.get("scan_store")
    if scan_store is not None:
        await scan_store.close()
    redis: Redis | None = ctx.get("redis")
    if redis is not None:
        await redis.aclose()


class WorkerSettings:
    """ARQ worker configuration loaded via `arq app.worker.WorkerSettings`."""

    functions: ClassVar[list[Any]] = [
        func(run_url_scan_job, timeout=settings.worker_url_job_timeout_seconds),
        func(run_repo_scan_job, timeout=settings.worker_repo_job_timeout_seconds),
    ]
    on_startup = startup
    on_shutdown = shutdown
    redis_settings = RedisSettings.from_dsn(settings.redis_url)
    job_timeout = settings.worker_repo_job_timeout_seconds
    max_jobs = settings.worker_max_jobs
