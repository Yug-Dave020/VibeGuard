"""FastAPI gateway entrypoint for VibeGuard."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any
from uuid import uuid4

from arq import ArqRedis, create_pool
from arq.connections import RedisSettings
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from redis.asyncio import Redis
from security.rate_limit import RedisTokenBucketLimiter, extract_client_ip
from security.ssrf import SSRFBlockedError, validate_and_resolve_url

from app.config import settings
from app.sse import get_scan_state, init_scan_job, scan_exists, stream_scan_events
from shared.schemas.finding import ScanStatus


class UrlScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(..., min_length=4, max_length=2048, description="Public http(s) URL to scan.")


class EnqueueScanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    job_id: str
    status: ScanStatus
    target: str
    stream_url: str


rate_limiter = RedisTokenBucketLimiter(
    capacity=settings.rate_limit_capacity,
    refill_per_sec=settings.rate_limit_refill_per_sec,
)


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    application.state.redis = Redis.from_url(settings.redis_url, decode_responses=True)
    application.state.arq_pool = None
    try:
        yield
    finally:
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
        redis_client = Redis.from_url(settings.redis_url, decode_responses=True)
        request.app.state.redis = redis_client
    return redis_client


async def get_arq_pool(request: Request) -> ArqRedis:
    arq_pool: ArqRedis | None = getattr(request.app.state, "arq_pool", None)
    if arq_pool is None:
        arq_pool = await create_pool(RedisSettings.from_dsn(settings.redis_url))
        request.app.state.arq_pool = arq_pool
    return arq_pool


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
) -> EnqueueScanResponse:
    client_ip = extract_client_ip(request)
    limit_result = await rate_limiter.consume(redis, client_ip)
    response.headers["X-RateLimit-Limit"] = str(limit_result.limit)
    response.headers["X-RateLimit-Remaining"] = str(limit_result.remaining)

    if not limit_result.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please wait before starting another scan.",
            headers={
                "Retry-After": str(limit_result.retry_after),
                "X-RateLimit-Limit": str(limit_result.limit),
                "X-RateLimit-Remaining": "0",
            },
        )

    # Validate target before enqueuing so blocked internal/metadata targets fail fast;
    # the worker re-validates immediately prior to fetching to mitigate DNS rebinding.
    try:
        resolved = await validate_and_resolve_url(payload.url)
    except SSRFBlockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    job_id = str(uuid4())
    await init_scan_job(redis, job_id, resolved.url, ttl_seconds=settings.scan_ttl_seconds)
    await arq_pool.enqueue_job("run_url_scan_job", job_id, resolved.url)

    return EnqueueScanResponse(
        job_id=job_id,
        status=ScanStatus.PENDING,
        target=resolved.url,
        stream_url=f"/api/scans/{job_id}/stream",
    )


@app.get("/api/scans/{job_id}/stream", tags=["scans"])
async def stream_url_scan(
    job_id: str,
    redis: Annotated[Redis, Depends(get_redis)],
) -> StreamingResponse:
    if not await scan_exists(redis, job_id):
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
    redis: Annotated[Redis, Depends(get_redis)],
) -> dict[str, Any]:
    state = await get_scan_state(redis, job_id)
    if state is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found.")
    return state
