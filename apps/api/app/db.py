"""PostgreSQL persistence for per-user and anonymous VibeGuard scan history."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import asyncpg
from pydantic import BaseModel, ConfigDict

from shared.schemas.finding import ScanReport, ScanStatus

logger = logging.getLogger(__name__)

SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS scans (
        id VARCHAR(64) PRIMARY KEY,
        user_id VARCHAR(128) NULL,
        target TEXT NOT NULL,
        mode VARCHAR(16) NOT NULL,
        status VARCHAR(24) NOT NULL,
        score DOUBLE PRECISION NULL,
        grade VARCHAR(4) NULL,
        report_json JSONB NULL,
        error_message TEXT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        completed_at TIMESTAMPTZ NULL
    )
    """,
    "ALTER TABLE scans ADD COLUMN IF NOT EXISTS user_id VARCHAR(128)",
    "CREATE INDEX IF NOT EXISTS ix_scans_user_id_created_at ON scans (user_id, created_at DESC)",
)


class ScanSummaryRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    target: str
    mode: str
    status: str
    score: float | None = None
    grade: str | None = None
    created_at: datetime
    completed_at: datetime | None = None


class ScanHistoryStore(Protocol):
    async def ensure_schema(self) -> bool: ...

    async def create_scan(
        self,
        *,
        scan_id: str,
        target: str,
        mode: str,
        user_id: str | None = None,
        status: str = ScanStatus.PENDING.value,
        created_at: datetime | None = None,
    ) -> None: ...

    async def mark_completed(self, scan_id: str, report: ScanReport) -> None: ...

    async def mark_failed(self, scan_id: str, error_message: str) -> None: ...

    async def list_user_scans(
        self, user_id: str, *, limit: int = 50
    ) -> list[ScanSummaryRecord]: ...

    async def get_scan_for_user(
        self, scan_id: str, user_id: str
    ) -> dict[str, Any] | None: ...

    async def close(self) -> None: ...


def to_asyncpg_connection_params(database_url: str) -> tuple[str, str | None]:
    """Convert SQLAlchemy-style DATABASE_URL into an asyncpg DSN + optional ssl mode."""
    parsed = urlsplit(database_url.strip())
    scheme = parsed.scheme.lower()
    if scheme in {"postgresql+asyncpg", "postgres"}:
        scheme = "postgresql"

    ssl_mode: str | None = None
    kept_params: list[tuple[str, str]] = []
    for key, val in parse_qsl(parsed.query, keep_blank_values=True):
        lower = key.lower()
        if lower in {"ssl", "sslmode"}:
            if val.lower() in {"require", "verify-ca", "verify-full", "true", "1"}:
                ssl_mode = "require"
        elif lower == "channel_binding":
            continue
        else:
            kept_params.append((key, val))

    dsn = urlunsplit(
        (scheme, parsed.netloc, parsed.path, urlencode(kept_params), parsed.fragment)
    )
    return dsn, ssl_mode


class PostgresScanStore:
    """Asyncpg-backed scan history repository with graceful degradation if DB is offline."""

    def __init__(self, database_url: str) -> None:
        self._database_url = database_url
        self._pool: asyncpg.Pool | None = None
        self._schema_ready = False

    async def _get_pool(self) -> asyncpg.Pool | None:
        if self._pool is not None:
            return self._pool
        dsn, ssl_mode = to_asyncpg_connection_params(self._database_url)
        try:
            self._pool = await asyncpg.create_pool(
                dsn=dsn,
                ssl=ssl_mode,
                min_size=1,
                max_size=5,
                timeout=8.0,
                command_timeout=10.0,
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("PostgreSQL connection unavailable; scan history disabled: %s", exc)
            return None
        return self._pool

    async def ensure_schema(self) -> bool:
        if self._schema_ready and self._pool is not None:
            return True
        pool = await self._get_pool()
        if pool is None:
            return False
        try:
            async with pool.acquire() as conn:
                for stmt in SCHEMA_STATEMENTS:
                    await conn.execute(stmt)
            self._schema_ready = True
            return True
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to run PostgreSQL schema initialization: %s", exc)
            return False

    async def create_scan(
        self,
        *,
        scan_id: str,
        target: str,
        mode: str,
        user_id: str | None = None,
        status: str = ScanStatus.PENDING.value,
        created_at: datetime | None = None,
    ) -> None:
        if not await self.ensure_schema():
            return
        pool = await self._get_pool()
        if pool is None:
            return
        ts = created_at or datetime.now(UTC)
        try:
            async with pool.acquire() as conn:
                await conn.execute(
                    """
                    INSERT INTO scans (id, user_id, target, mode, status, created_at)
                    VALUES ($1, $2, $3, $4, $5, $6)
                    ON CONFLICT (id) DO NOTHING
                    """,
                    scan_id,
                    user_id,
                    target,
                    mode,
                    status,
                    ts,
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to persist initial scan record %s: %s", scan_id, exc)

    async def mark_completed(self, scan_id: str, report: ScanReport) -> None:
        if not await self.ensure_schema():
            return
        pool = await self._get_pool()
        if pool is None:
            return
        score = report.security_audit.security_score
        grade = report.security_audit.grade.value if report.security_audit.grade else None
        completed_at = report.completed_at or datetime.now(UTC)
        report_payload = json.dumps(report.model_dump(mode="json"))
        try:
            async with pool.acquire() as conn:
                await conn.execute(
                    """
                    UPDATE scans
                    SET status = $2,
                        score = $3,
                        grade = $4,
                        report_json = $5::jsonb,
                        error_message = NULL,
                        completed_at = $6
                    WHERE id = $1
                    """,
                    scan_id,
                    report.status.value,
                    score,
                    grade,
                    report_payload,
                    completed_at,
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to persist completed scan %s: %s", scan_id, exc)

    async def mark_failed(self, scan_id: str, error_message: str) -> None:
        if not await self.ensure_schema():
            return
        pool = await self._get_pool()
        if pool is None:
            return
        try:
            async with pool.acquire() as conn:
                await conn.execute(
                    """
                    UPDATE scans
                    SET status = $2,
                        error_message = $3,
                        completed_at = $4
                    WHERE id = $1
                    """,
                    scan_id,
                    ScanStatus.FAILED.value,
                    error_message[:1000],
                    datetime.now(UTC),
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to persist failed scan %s: %s", scan_id, exc)

    async def list_user_scans(
        self, user_id: str, *, limit: int = 50
    ) -> list[ScanSummaryRecord]:
        if not await self.ensure_schema():
            return []
        pool = await self._get_pool()
        if pool is None:
            return []
        safe_limit = max(1, min(100, limit))
        try:
            async with pool.acquire() as conn:
                rows = await conn.fetch(
                    """
                    SELECT id, target, mode, status, score, grade, created_at, completed_at
                    FROM scans
                    WHERE user_id = $1
                    ORDER BY created_at DESC
                    LIMIT $2
                    """,
                    user_id,
                    safe_limit,
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to list scans for user %s: %s", user_id, exc)
            return []

        return [
            ScanSummaryRecord(
                id=str(row["id"]),
                target=str(row["target"]),
                mode=str(row["mode"]),
                status=str(row["status"]),
                score=float(row["score"]) if row["score"] is not None else None,
                grade=str(row["grade"]) if row["grade"] is not None else None,
                created_at=row["created_at"],
                completed_at=row["completed_at"],
            )
            for row in rows
        ]

    async def get_scan_for_user(
        self, scan_id: str, user_id: str
    ) -> dict[str, Any] | None:
        if not await self.ensure_schema():
            return None
        pool = await self._get_pool()
        if pool is None:
            return None
        try:
            async with pool.acquire() as conn:
                row = await conn.fetchrow(
                    """
                    SELECT id, target, mode, status, score, grade, report_json, error_message, created_at, completed_at
                    FROM scans
                    WHERE id = $1 AND user_id = $2
                    """,
                    scan_id,
                    user_id,
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to fetch scan %s for user %s: %s", scan_id, user_id, exc)
            return None

        if row is None:
            return None

        state: dict[str, Any] = {
            "job_id": str(row["id"]),
            "target": str(row["target"]),
            "mode": str(row["mode"]),
            "status": str(row["status"]),
            "created_at": row["created_at"].isoformat() if row["created_at"] else None,
        }
        if row["error_message"]:
            state["error"] = str(row["error_message"])
        raw_report = row["report_json"]
        if isinstance(raw_report, str):
            try:
                state["report"] = json.loads(raw_report)
            except ValueError:
                pass
        elif isinstance(raw_report, dict):
            state["report"] = raw_report
        return state

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None
            self._schema_ready = False
