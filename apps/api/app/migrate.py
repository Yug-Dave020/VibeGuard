"""Idempotent PostgreSQL schema migration runner for VibeGuard."""

from __future__ import annotations

import asyncio
import sys

from app.config import settings
from app.db import PostgresScanStore


async def run_migrations() -> bool:
    store = PostgresScanStore(settings.database_url)
    try:
        return await store.ensure_schema()
    finally:
        await store.close()


def main() -> int:
    ok = asyncio.run(run_migrations())
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
