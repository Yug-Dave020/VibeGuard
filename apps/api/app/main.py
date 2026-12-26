"""FastAPI gateway entrypoint for VibeGuard."""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Annotated, Any
from uuid import uuid4

from arq import ArqRedis, create_pool
from arq.connections import RedisSettings
from fastapi import (
    Depends,
    FastAPI,
    File,
    Form,
    HTTPException,
    Request,
    Response,
    UploadFile,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from redis.asyncio import Redis
from scanner_static.ingest import (
    MAX_ARCHIVE_BYTES,
    IngestionError,
    validate_github_repo_url,
)
from security.rate_limit import RedisTokenBucketLimiter, extract_client_ip
from security.ssrf import SSRFBlockedError, validate_and_resolve_url

from app.config import settings
from app.db import PostgresScanStore, ScanHistoryStore, ScanSummaryRecord
from app.sse import (
    get_cached_scan_job,
    get_scan_state,
    init_scan_job,
    store_archive_payload,
    stream_scan_events,
    verify_scan_access,
)
from shared.schemas.finding import ScanStatus

_ZIP_MAGIC_PREFIXES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_VALID_USER_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


class UrlScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(..., min_length=4, max_length=2048, description="Public http(s) URL to scan.")
    force_rescan: bool = Field(default=False, description="Bypass Redis scan cache and run a fresh scan.")


class EnqueueScanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    job_id: str
    status: ScanStatus
    target: str
    stream_url: str
    cached: bool = False


url_rate_limiter = RedisTokenBucketLimiter(
    capacity=settings.rate_limit_url_scans_per_hour,
    refill_per_sec=settings.rate_limit_url_scans_per_hour / 3600.0,
    key_prefix="vibeguard:ratelimit:url",
)

repo_rate_limiter = RedisTokenBucketLimiter(
    capacity=settings.rate_limit_repo_scans_per_hour,
    refill_per_sec=settings.rate_limit_repo_scans_per_hour / 3600.0,
    key_prefix="vibeguard:ratelimit:repo",
)


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncGenerator[None, None]:
    application.state.redis = Redis.from_url(
        settings.redis_url,
        decode_responses=True,
        health_check_interval=30,
        retry_on_timeout=True,
    )
    application.state.arq_pool = None
    scan_store = PostgresScanStore(settings.database_url)
    await scan_store.ensure_schema()
    application.state.scan_store = scan_store
    try:
        yield
    finally:
        await scan_store.close()
        arq_pool: ArqRedis | None = getattr(application.state, "arq_pool", None)
        if arq_pool is not None:
            await arq_pool.aclose()
        redis_client: Redis | None = getattr(application.state, "redis", None)
        if redis_client is not None:
            await redis_client.aclose()


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Hybrid security and product-quality scanner gateway for AI-generated web applications.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


async def get_redis(request: Request) -> Redis:
    redis_client: Redis | None = getattr(request.app.state, "redis", None)
    if redis_client is None:
        redis_client = Redis.from_url(
            settings.redis_url,
            decode_responses=True,
            health_check_interval=30,
            retry_on_timeout=True,
        )
        request.app.state.redis = redis_client
    return redis_client


async def get_arq_pool(request: Request) -> ArqRedis:
    arq_pool: ArqRedis | None = getattr(request.app.state, "arq_pool", None)
    if arq_pool is None:
        arq_pool = await create_pool(RedisSettings.from_dsn(settings.redis_url))
        request.app.state.arq_pool = arq_pool
    return arq_pool


async def get_scan_store(request: Request) -> ScanHistoryStore:
    store: ScanHistoryStore | None = getattr(request.app.state, "scan_store", None)
    if store is None:
        store = PostgresScanStore(settings.database_url)
        request.app.state.scan_store = store
    return store


def _verify_internal_secret(request: Request) -> bool:
    expected = settings.internal_api_secret.strip()
    if not expected:
        return True
    provided = (request.headers.get("x-internal-secret") or "").strip()
    return bool(provided) and hmac.compare_digest(provided, expected)


def _extract_user_id(request: Request, *, required: bool = False) -> str | None:
    raw_user = (request.headers.get("x-user-id") or "").strip()
    if not raw_user:
        if required:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required (missing X-User-Id header).",
            )
        return None
    if not _verify_internal_secret(request):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid internal authentication secret.",
        )
    if not _VALID_USER_ID_RE.match(raw_user):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid X-User-Id header format.",
        )
    return raw_user


def _sign_stream_token(job_id: str) -> str:
    key = (settings.internal_api_secret or settings.redis_url).encode()
    return hmac.new(key, f"sse:{job_id}".encode(), hashlib.sha256).hexdigest()[:32]


def _verify_stream_token(job_id: str, token: str | None) -> bool:
    if not token:
        return False
    return hmac.compare_digest(token.strip(), _sign_stream_token(job_id))


def _build_stream_url(job_id: str, *, include_token: bool) -> str:
    base = f"/api/scans/{job_id}/stream"
    if not include_token:
        return base
    return f"{base}?st={_sign_stream_token(job_id)}"


def _resolve_tenant_scope(request: Request, user_id: str | None = None) -> str:
    # Prefer verified user or server-authenticated tenant identity; otherwise bind to the
    # verified socket peer IP (ignoring untrusted X-Forwarded-For unless proxy trust is enabled).
    if user_id:
        return f"user:{user_id}"
    auth_tenant = getattr(request.state, "tenant_id", None)
    if isinstance(auth_tenant, str) and auth_tenant.strip():
        return f"tenant:{auth_tenant.strip()}"
    client_ip = extract_client_ip(request, trust_proxy_headers=settings.trust_proxy_headers)
    return f"ip:{client_ip}"


async def _enforce_rate_limit(
    request: Request,
    response: Response,
    redis: Redis,
    limiter: RedisTokenBucketLimiter,
    scan_label: str,
) -> None:
    client_ip = extract_client_ip(request, trust_proxy_headers=settings.trust_proxy_headers)
    limit_result = await limiter.consume(redis, client_ip)
    response.headers["X-RateLimit-Limit"] = str(limit_result.limit)
    response.headers["X-RateLimit-Remaining"] = str(limit_result.remaining)

    if not limit_result.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"Rate limit exceeded for {scan_label} scans ({limit_result.limit}/hour per IP). "
                f"Try again in {limit_result.retry_after}s."
            ),
            headers={
                "Retry-After": str(limit_result.retry_after),
                "X-RateLimit-Limit": str(limit_result.limit),
                "X-RateLimit-Remaining": "0",
            },
        )


@app.get("/health", tags=["system"])
async def health() -> dict[str, str]:
    return {
        "status": "ok",
        "service": "vibeguard-api",
        "version": settings.app_version,
        "env": settings.app_env,
    }


@app.post(
    "/api/scans/url",
    response_model=EnqueueScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["scans"],
)
async def enqueue_url_scan(
    payload: UrlScanRequest,
    request: Request,
    response: Response,
    redis: Annotated[Redis, Depends(get_redis)],
    arq_pool: Annotated[ArqRedis, Depends(get_arq_pool)],
    scan_store: Annotated[ScanHistoryStore, Depends(get_scan_store)],
) -> EnqueueScanResponse:
    await _enforce_rate_limit(request, response, redis, url_rate_limiter, "URL")
    user_id = _extract_user_id(request, required=False)

    # Validate target before enqueuing so blocked internal/metadata targets fail fast;
    # the worker re-validates immediately prior to fetching to mitigate DNS rebinding.
    try:
        resolved = await validate_and_resolve_url(payload.url)
    except SSRFBlockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    tenant_scope = _resolve_tenant_scope(request, user_id=user_id)
    if not payload.force_rescan:
        cached_job_id = await get_cached_scan_job(
            redis, "url", resolved.url, tenant_scope=tenant_scope
        )
        if cached_job_id:
            return EnqueueScanResponse(
                job_id=cached_job_id,
                status=ScanStatus.COMPLETED,
                target=resolved.url,
                stream_url=_build_stream_url(cached_job_id, include_token=bool(user_id)),
                cached=True,
            )

    job_id = str(uuid4())
    await init_scan_job(
        redis,
        job_id,
        resolved.url,
        ttl_seconds=settings.scan_ttl_seconds,
        tenant_scope=tenant_scope,
    )
    await scan_store.create_scan(
        scan_id=job_id,
        target=resolved.url,
        mode="url",
        user_id=user_id,
    )
    await arq_pool.enqueue_job("run_url_scan_job", job_id, resolved.url, tenant_scope)

    return EnqueueScanResponse(
        job_id=job_id,
        status=ScanStatus.PENDING,
        target=resolved.url,
        stream_url=_build_stream_url(job_id, include_token=bool(user_id)),
    )


@app.post(
    "/api/scans/repo",
    response_model=EnqueueScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["scans"],
)
async def enqueue_repo_scan(
    request: Request,
    response: Response,
    redis: Annotated[Redis, Depends(get_redis)],
    arq_pool: Annotated[ArqRedis, Depends(get_arq_pool)],
    scan_store: Annotated[ScanHistoryStore, Depends(get_scan_store)],
    repo_url: Annotated[str | None, Form()] = None,
    archive: Annotated[UploadFile | None, File()] = None,
    force_rescan: Annotated[bool, Form()] = False,
) -> EnqueueScanResponse:
    await _enforce_rate_limit(request, response, redis, repo_rate_limiter, "repository")
    user_id = _extract_user_id(request, required=False)

    cleaned_repo = (repo_url or "").strip() or None
    has_file = archive is not None and bool(archive.filename)

    if bool(cleaned_repo) == has_file:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide either a public GitHub repo_url or an uploaded .zip archive (not both).",
        )

    tenant_scope = _resolve_tenant_scope(request, user_id=user_id)
    if cleaned_repo is not None:
        try:
            normalized_repo = validate_github_repo_url(cleaned_repo)
        except IngestionError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        target_label = normalized_repo.removesuffix(".git")
        if not force_rescan:
            cached_job_id = await get_cached_scan_job(
                redis, "repo", normalized_repo, tenant_scope=tenant_scope
            )
            if cached_job_id:
                return EnqueueScanResponse(
                    job_id=cached_job_id,
                    status=ScanStatus.COMPLETED,
                    target=target_label,
                    stream_url=_build_stream_url(cached_job_id, include_token=bool(user_id)),
                    cached=True,
                )

        job_id = str(uuid4())
        await init_scan_job(
            redis,
            job_id,
            target_label,
            ttl_seconds=settings.scan_ttl_seconds,
            tenant_scope=tenant_scope,
        )
        await scan_store.create_scan(
            scan_id=job_id,
            target=target_label,
            mode="repo",
            user_id=user_id,
        )
        await arq_pool.enqueue_job(
            "run_repo_scan_job",
            job_id,
            target_label,
            normalized_repo,
            False,
            tenant_scope,
        )
        return EnqueueScanResponse(
            job_id=job_id,
            status=ScanStatus.PENDING,
            target=target_label,
            stream_url=_build_stream_url(job_id, include_token=bool(user_id)),
        )

    assert archive is not None
    filename = (archive.filename or "archive.zip").strip()
    if not filename.lower().endswith(".zip"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .zip archives are supported for repository uploads.",
        )

    # Read up to MAX_ARCHIVE_BYTES + 1 to reject oversized uploads before buffering huge payloads.
    archive_bytes = await archive.read(MAX_ARCHIVE_BYTES + 1)
    if len(archive_bytes) > MAX_ARCHIVE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Archive exceeds maximum upload limit of {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB.",
        )
    if len(archive_bytes) < 4 or not archive_bytes.startswith(_ZIP_MAGIC_PREFIXES):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file does not have a valid ZIP archive header.",
        )

    job_id = str(uuid4())
    target_label = f"zip://{filename}"
    await init_scan_job(
        redis,
        job_id,
        target_label,
        ttl_seconds=settings.scan_ttl_seconds,
        tenant_scope=tenant_scope,
    )
    await scan_store.create_scan(
        scan_id=job_id,
        target=target_label,
        mode="zip",
        user_id=user_id,
    )
    await store_archive_payload(
        redis,
        job_id,
        archive_bytes,
        tenant_scope=tenant_scope,
        ttl_seconds=600,
    )
    await arq_pool.enqueue_job(
        "run_repo_scan_job",
        job_id,
        target_label,
        None,
        True,
        tenant_scope,
    )

    return EnqueueScanResponse(
        job_id=job_id,
        status=ScanStatus.PENDING,
        target=target_label,
        stream_url=_build_stream_url(job_id, include_token=bool(user_id)),
    )


@app.get("/api/scans/me", response_model=list[ScanSummaryRecord], tags=["scans"])
async def list_my_scans(
    request: Request,
    scan_store: Annotated[ScanHistoryStore, Depends(get_scan_store)],
) -> list[ScanSummaryRecord]:
    user_id = _extract_user_id(request, required=True)
    assert user_id is not None
    return await scan_store.list_user_scans(user_id, limit=50)


@app.get("/api/scans/{job_id}/stream", tags=["scans"])
async def stream_url_scan(
    job_id: str,
    request: Request,
    redis: Annotated[Redis, Depends(get_redis)],
    st: str | None = None,
) -> StreamingResponse:
    user_id = _extract_user_id(request, required=False)
    tenant_scope = _resolve_tenant_scope(request, user_id=user_id)
    authorized = _verify_stream_token(job_id, st) or await verify_scan_access(
        redis, job_id, tenant_scope=tenant_scope
    )
    if not authorized:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found.")

    return StreamingResponse(
        stream_scan_events(redis, job_id),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/api/scans/{job_id}", tags=["scans"])
async def get_url_scan(
    job_id: str,
    request: Request,
    redis: Annotated[Redis, Depends(get_redis)],
    scan_store: Annotated[ScanHistoryStore, Depends(get_scan_store)],
) -> dict[str, Any]:
    user_id = _extract_user_id(request, required=False)
    tenant_scope = _resolve_tenant_scope(request, user_id=user_id)
    state = await get_scan_state(redis, job_id, tenant_scope=tenant_scope)
    if state is None and user_id is not None:
        state = await scan_store.get_scan_for_user(job_id, user_id)
    if state is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found.")
    return state
