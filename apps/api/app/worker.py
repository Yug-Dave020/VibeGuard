"""ARQ background worker entrypoint for VibeGuard scan orchestration."""

from __future__ import annotations

from typing import Any

from arq.connections import RedisSettings

from app.config import settings


async def ping_job(ctx: dict[str, Any]) -> dict[str, str]:
    """Minimal no-op job to confirm worker connectivity."""
    return {"status": "ok", "worker": "vibeguard-worker"}


async def startup(ctx: dict[str, Any]) -> None:
    """Worker startup hook."""
    ctx["app_env"] = settings.app_env


async def shutdown(ctx: dict[str, Any]) -> None:
    """Worker shutdown hook."""


class WorkerSettings:
    """ARQ worker configuration loaded via `arq app.worker.WorkerSettings`."""

    functions = [ping_job]
    on_startup = startup
    on_shutdown = shutdown
    redis_settings = RedisSettings.from_dsn(settings.redis_url)
