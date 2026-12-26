"""Integration tests for Mode B static scanner orchestrator and POST /api/scans/repo."""

from __future__ import annotations

import io
import zipfile

import httpx
import pytest
from app.main import app, get_arq_pool, get_redis, get_scan_store
from scanner_static.main import run_repo_static_scan
from tests.test_api_sse_and_ratelimit import FakeArqPool, FakeRedis, _NoopScanStore

from shared.schemas.finding import ScanStatus, SecurityGrade, Severity


def _build_vulnerable_repo_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "demo/app/api/orders/route.ts",
            "import { NextResponse } from 'next/server';\n"
            "import { prisma } from '@/lib/db';\n"
            "export async function POST(req: Request) {\n"
            "  const body = await req.json();\n"
            "  const order = await prisma.order.create({ data: body });\n"
            "  return NextResponse.json(order);\n"
            "}\n",
        )
        zf.writestr(
            "demo/components/AdminPanel.tsx",
            '"use client";\n'
            "export function AdminPanel() {\n"
            "  const secret = process.env.SUPABASE_SERVICE_ROLE_KEY;\n"
            "  return <div>{secret}</div>;\n"
            "}\n",
        )
        zf.writestr(
            "demo/supabase/migrations/001_init.sql",
            "CREATE TABLE public.invoices (\n"
            "  id uuid primary key,\n"
            "  amount integer not null\n"
            ");\n"
            "CREATE POLICY allow_all_writes ON public.invoices FOR INSERT WITH CHECK (true);\n",
        )
        zf.writestr(
            "demo/backend/main.py",
            "from fastapi import FastAPI\n"
            "from fastapi.middleware.cors import CORSMiddleware\n"
            "app = FastAPI()\n"
            'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)\n'
            "def find_user(cursor, uid):\n"
            '    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n'
            "def get_profile(user):\n"
            "    return user.model_dump()\n",
        )
        zf.writestr(
            "demo/package.json",
            '{\n  "dependencies": {\n    "ghost-vibe-sdk": "^1.0.0"\n  }\n}\n',
        )
    return buf.getvalue()


@pytest.mark.asyncio
async def test_run_repo_static_scan_end_to_end_on_zip() -> None:
    archive_bytes = _build_vulnerable_repo_zip()

    def registry_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/ghost-vibe-sdk"):
            return httpx.Response(404)
        return httpx.Response(200, json={})

    async with httpx.AsyncClient(transport=httpx.MockTransport(registry_handler)) as client:
        report = await run_repo_static_scan(
            scan_id="repo-scan-1",
            target_label="zip://demo.zip",
            archive_bytes=archive_bytes,
            http_client=client,
        )

    assert report.status == ScanStatus.COMPLETED
    assert report.security_audit.grade == SecurityGrade.F
    findings = report.security_audit.findings
    cwes = {f.cwe for f in findings}
    categories = {f.category for f in findings}

    assert {"static_analysis", "supply_chain"}.issubset(categories)
    assert "CWE-306" in cwes  # Next.js missing auth
    assert "CWE-200" in cwes  # Client component server env leak & model_dump
    assert "CWE-862" in cwes  # Missing SQL RLS
    assert "CWE-732" in cwes  # Permissive public write RLS policy
    assert "CWE-89" in cwes   # Raw SQL interpolation
    assert "CWE-942" in cwes  # FastAPI CORS wildcard + credentials
    assert "CWE-1357" in cwes  # Hallucinated npm package
    assert any(f.severity == Severity.CRITICAL for f in findings)
    # Code context snippets must include numbered source lines.
    assert any("|" in f.evidence for f in findings)


@pytest.mark.asyncio
async def test_static_and_secret_scanners_ignore_test_fixtures() -> None:
    stripe_key = "sk_live_" + "51Nx9kLmQ7pRtW2vXy8zAbCdEfGhIjKlMnOpQrStUvWxYz"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "demo/tests/test_static_scanner.py",
            f'STRIPE = "{stripe_key}"\n'
            'cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n',
        )
        zf.writestr(
            "demo/apps/api/tests/fixture.sql",
            "CREATE TABLE public.mock_users (id uuid primary key);\n",
        )
        zf.writestr(
            "demo/test_auth.py",
            f'API_KEY = "{stripe_key}"\n',
        )
        zf.writestr(
            "demo/src/app.test.ts",
            '"use client";\nconst s = process.env.SUPER_SECRET_KEY;\n',
        )
        zf.writestr(
            "demo/src/app.spec.tsx",
            f'export const k = "{stripe_key}";\n',
        )
        zf.writestr(
            "demo/services/scanner-static/scanner_static/rule_fallback.py",
            'MSG = \'FastAPI CORSMiddleware allows wildcard allow_origins=["*"] with allow_credentials=True.\'\n',
        )
        zf.writestr(
            "demo/services/scanner-static/rules/api_frameworks.yaml",
            'pattern: allow_origins=["*", ...], allow_credentials=True\n',
        )
        zf.writestr(
            "demo/src/clean.ts",
            "export const ok = true;\n",
        )

    report = await run_repo_static_scan(
        scan_id="repo-scan-fixtures",
        target_label="zip://fixtures.zip",
        archive_bytes=buf.getvalue(),
    )

    assert report.status == ScanStatus.COMPLETED
    assert report.security_audit.findings == []
    assert report.security_audit.grade == SecurityGrade.A


@pytest.mark.asyncio
async def test_post_scans_repo_git_and_zip_multipart(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_redis = FakeRedis()
    fake_arq = FakeArqPool()

    monkeypatch.setattr("app.main.repo_rate_limiter.capacity", 10)
    app.dependency_overrides[get_redis] = lambda: fake_redis
    app.dependency_overrides[get_arq_pool] = lambda: fake_arq
    app.dependency_overrides[get_scan_store] = lambda: _NoopScanStore()

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Non-GitHub repo URL is rejected with 400.
            bad_repo = await client.post("/api/scans/repo", data={"repo_url": "https://evil.internal/a/b"})
            assert bad_repo.status_code == 400

            # 2. Valid public GitHub repo URL enqueues run_repo_scan_job.
            ok_repo = await client.post("/api/scans/repo", data={"repo_url": "https://github.com/vercel/next.js"})
            assert ok_repo.status_code == 202
            body = ok_repo.json()
            assert body["target"] == "https://github.com/vercel/next.js"
            assert fake_arq.enqueued[0][0] == "run_repo_scan_job"

            # 3. Valid ZIP archive upload stores payload in Redis and enqueues worker job.
            zip_bytes = _build_vulnerable_repo_zip()
            ok_zip = await client.post(
                "/api/scans/repo",
                files={"archive": ("demo.zip", zip_bytes, "application/zip")},
            )
            assert ok_zip.status_code == 202
            zip_body = ok_zip.json()
            assert zip_body["target"] == "zip://demo.zip"
            assert any(k.endswith(f":{zip_body['job_id']}:archive") for k in fake_redis.kv)

            # 4. Non-ZIP file upload is rejected with 400.
            bad_zip = await client.post(
                "/api/scans/repo",
                files={"archive": ("malware.zip", b"not-a-zip-header", "application/zip")},
            )
            assert bad_zip.status_code == 400
    finally:
        app.dependency_overrides.clear()
