"""Tests for PostgreSQL scan history store, X-User-Id linkage, INTERNAL_API_SECRET, and GET /api/scans/me."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from app.db import ScanSummaryRecord, to_asyncpg_connection_params
from app.main import app, get_arq_pool, get_redis, get_scan_store
from security.ssrf import ResolvedTarget
from tests.test_api_sse_and_ratelimit import FakeArqPool, FakeRedis

from shared.schemas.finding import (
    ScanReport,
    ScanStatus,
    SecurityAuditReport,
    SecurityGrade,
)


class FakeScanStore:
    """In-memory ScanHistoryStore test double mirroring PostgresScanStore semantics."""

    def __init__(self) -> None:
        self.rows: dict[str, dict[str, Any]] = {}

    async def ensure_schema(self) -> bool:
        return True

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
        self.rows[scan_id] = {
            "id": scan_id,
            "user_id": user_id,
            "target": target,
            "mode": mode,
            "status": status,
            "score": None,
            "grade": None,
            "report": None,
            "error": None,
            "created_at": created_at or datetime.now(UTC),
            "completed_at": None,
        }

    async def mark_completed(self, scan_id: str, report: ScanReport) -> None:
        row = self.rows.get(scan_id)
        if row is None:
            return
        row["status"] = report.status.value
        row["score"] = report.security_audit.security_score
        row["grade"] = report.security_audit.grade.value if report.security_audit.grade else None
        row["report"] = report.model_dump(mode="json")
        row["completed_at"] = report.completed_at or datetime.now(UTC)

    async def mark_failed(self, scan_id: str, error_message: str) -> None:
        row = self.rows.get(scan_id)
        if row is None:
            return
        row["status"] = ScanStatus.FAILED.value
        row["error"] = error_message
        row["completed_at"] = datetime.now(UTC)

    async def list_user_scans(
        self, user_id: str, *, limit: int = 50
    ) -> list[ScanSummaryRecord]:
        matched = [r for r in self.rows.values() if r["user_id"] == user_id]
        matched.sort(key=lambda r: r["created_at"], reverse=True)
        return [
            ScanSummaryRecord(
                id=r["id"],
                target=r["target"],
                mode=r["mode"],
                status=r["status"],
                score=r["score"],
                grade=r["grade"],
                created_at=r["created_at"],
                completed_at=r["completed_at"],
            )
            for r in matched[:limit]
        ]

    async def get_scan_for_user(
        self, scan_id: str, user_id: str
    ) -> dict[str, Any] | None:
        row = self.rows.get(scan_id)
        if row is None or row["user_id"] != user_id:
            return None
        state: dict[str, Any] = {
            "job_id": row["id"],
            "target": row["target"],
            "mode": row["mode"],
            "status": row["status"],
            "created_at": row["created_at"].isoformat(),
        }
        if row["report"] is not None:
            state["report"] = row["report"]
        return state

    async def close(self) -> None:
        return None


def test_to_asyncpg_connection_params_normalizes_neon_and_local_urls() -> None:
    dsn, ssl = to_asyncpg_connection_params(
        "postgresql+asyncpg://user:pass@ep-demo.neon.tech/neondb?ssl=require&channel_binding=require"
    )
    assert dsn == "postgresql://user:pass@ep-demo.neon.tech/neondb"
    assert ssl == "require"

    local_dsn, local_ssl = to_asyncpg_connection_params(
        "postgresql+asyncpg://vibeguard:dev@localhost:5432/vibeguard"
    )
    assert local_dsn == "postgresql://vibeguard:dev@localhost:5432/vibeguard"
    assert local_ssl is None


@pytest.mark.asyncio
async def test_scan_history_user_linkage_internal_secret_and_db_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_redis = FakeRedis()
    fake_arq = FakeArqPool()
    fake_store = FakeScanStore()

    async def _fake_resolve(url: str) -> ResolvedTarget:
        return ResolvedTarget(url=url, hostname="example.com", port=443, resolved_ips=("93.184.216.34",))

    monkeypatch.setattr("app.main.validate_and_resolve_url", _fake_resolve)
    monkeypatch.setattr("app.main.url_rate_limiter.capacity", 20)
    monkeypatch.setattr("app.main.repo_rate_limiter.capacity", 20)
    monkeypatch.setattr("app.main.settings.internal_api_secret", "shared-test-secret")

    app.dependency_overrides[get_redis] = lambda: fake_redis
    app.dependency_overrides[get_arq_pool] = lambda: fake_arq
    app.dependency_overrides[get_scan_store] = lambda: fake_store

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. GET /api/scans/me requires X-User-Id.
            unauth = await client.get("/api/scans/me")
            assert unauth.status_code == 401

            # 2. Spoofed X-User-Id without valid X-Internal-Secret is rejected with 401.
            spoofed = await client.get("/api/scans/me", headers={"X-User-Id": "octocat"})
            assert spoofed.status_code == 401

            # 3. Anonymous scan succeeds with user_id = None.
            anon = await client.post("/api/scans/url", json={"url": "https://example.com"})
            assert anon.status_code == 202
            anon_id = anon.json()["job_id"]
            assert fake_store.rows[anon_id]["user_id"] is None

            # 4. Signed-in scan links user_id and returns a signed SSE stream_url.
            auth_headers = {
                "X-User-Id": "octocat",
                "X-Internal-Secret": "shared-test-secret",
            }
            user_url = await client.post(
                "/api/scans/url",
                json={"url": "https://example.com"},
                headers=auth_headers,
            )
            assert user_url.status_code == 202
            user_url_body = user_url.json()
            assert "?st=" in user_url_body["stream_url"]
            url_scan_id = user_url_body["job_id"]
            assert fake_store.rows[url_scan_id]["user_id"] == "octocat"

            # Make the repo scan slightly newer to verify created_at DESC ordering.
            fake_store.rows[url_scan_id]["created_at"] = datetime.now(UTC) - timedelta(minutes=5)
            user_repo = await client.post(
                "/api/scans/repo",
                data={"repo_url": "https://github.com/Yug-Dave020/VibeGuard"},
                headers=auth_headers,
            )
            assert user_repo.status_code == 202
            repo_scan_id = user_repo.json()["job_id"]
            assert fake_store.rows[repo_scan_id]["user_id"] == "octocat"
            assert fake_store.rows[repo_scan_id]["mode"] == "repo"

            # Mark completed in DB and clear Redis to verify DB fallback on GET /api/scans/{id}.
            report = ScanReport(
                scan_id=repo_scan_id,
                target="https://github.com/Yug-Dave020/VibeGuard",
                status=ScanStatus.COMPLETED,
                security_audit=SecurityAuditReport(
                    overall_risk_score=0.0,
                    security_score=100.0,
                    grade=SecurityGrade.A,
                    summary="Grade A (100/100)",
                    findings=[],
                ),
            )
            await fake_store.mark_completed(repo_scan_id, report)
            fake_redis.kv.clear()

            # 5. GET /api/scans/me returns only octocat's scans ordered newest first.
            me_resp = await client.get("/api/scans/me", headers=auth_headers)
            assert me_resp.status_code == 200
            items = me_resp.json()
            assert [item["id"] for item in items] == [repo_scan_id, url_scan_id]
            assert items[0]["score"] == 100.0
            assert items[0]["grade"] == "A"
            assert items[0]["status"] == "COMPLETED"

            # 6. GET /api/scans/{job_id} falls back to Postgres for the owner and denies other users.
            fetched = await client.get(f"/api/scans/{repo_scan_id}", headers=auth_headers)
            assert fetched.status_code == 200
            assert fetched.json()["report"]["security_audit"]["security_score"] == 100.0

            other_user = await client.get(
                f"/api/scans/{repo_scan_id}",
                headers={"X-User-Id": "intruder", "X-Internal-Secret": "shared-test-secret"},
            )
            assert other_user.status_code == 404
    finally:
        app.dependency_overrides.clear()
