"""FastAPI gateway entrypoint for VibeGuard."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Hybrid security and product-quality scanner gateway for AI-generated web applications.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health", tags=["system"])
async def health() -> dict[str, str]:
    """Liveness endpoint used by Docker healthchecks and readiness probes."""
    return {
        "status": "ok",
        "service": "vibeguard-api",
        "version": settings.app_version,
        "env": settings.app_env,
    }
