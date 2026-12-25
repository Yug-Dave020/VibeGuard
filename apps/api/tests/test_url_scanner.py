"""Unit tests for the Mode A async live URL scanner (headers, JS chunks, passive probes, scoring)."""

from __future__ import annotations

import httpx
import pytest
from app.scanner.url_scanner import run_live_url_scan

from shared.schemas.finding import ScanStatus, SecurityGrade, Severity


async def _public_resolver(hostname: str, port: int) -> list[str]:
    _ = (hostname, port)
    return ["93.184.216.34"]


@pytest.mark.asyncio
async def test_live_url_scan_detects_posture_secrets_and_genuine_exposures() -> None:
    stripe_key = "sk_live_" + "98ZyXwVuTsRqPoNmLkJiHgFeDcBa0123456789AbCd"

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/":
            return httpx.Response(
                200,
                headers={
                    "content-type": "text/html",
                    "access-control-allow-origin": "*",
                    "set-cookie": "session_id=abc123; Path=/",
                },
                text='<html><head><script src="/_next/static/chunks/app.js"></script></head><body>Hi</body></html>',
            )
        if path == "/_next/static/chunks/app.js":
            return httpx.Response(
                200,
                headers={"content-type": "application/javascript"},
                text=f'window.__CFG={{key:"{stripe_key}"}};',
            )
        if path == "/.env":
            return httpx.Response(
                200,
                headers={"content-type": "text/plain"},
                text="DATABASE_URL=postgres://u:p@host/db\nOPENAI_API_KEY=sk-1234567890\n",
            )
        if path == "/.git/config":
            return httpx.Response(
                200,
                headers={"content-type": "text/plain"},
                text="[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n",
            )
        if path == "/swagger.json":
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                text='{"openapi":"3.1.0","paths":{"/users":{}}}',
            )
        if path == "/api-docs":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text="<html><head><title>API Docs</title></head><body><div id='swagger-ui'></div></body></html>",
            )
        return httpx.Response(404, text="Not Found")

    progress_steps: list[str] = []

    async def on_progress(step: str, progress: int, message: str) -> None:
        _ = (progress, message)
        progress_steps.append(step)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        report = await run_live_url_scan(
            "https://demo.example.com/",
            scan_id="scan-123",
            on_progress=on_progress,
            http_client=client,
            resolver=_public_resolver,
        )

    assert report.status == ScanStatus.COMPLETED
    assert report.security_audit.grade == SecurityGrade.F
    assert report.security_audit.security_score == 0.0
    assert "ssrf_check" in progress_steps and "passive_probes" in progress_steps

    categories = {f.category for f in report.security_audit.findings}
    assert categories == {"http_posture", "secret_exposure", "exposed_endpoint"}
    assert any(f.severity == Severity.CRITICAL and "/.env" in f.source_file for f in report.security_audit.findings)
    assert any(f.severity == Severity.CRITICAL and "/.git/config" in f.source_file for f in report.security_audit.findings)
    assert any("/swagger.json" in f.source_file for f in report.security_audit.findings)
    assert any("/api-docs" in f.source_file for f in report.security_audit.findings)
    assert any("Hardcoded Stripe Live Key" in f.evidence for f in report.security_audit.findings)
    # Product & Uniqueness report remains strictly separated (None when no LLM key configured).
    assert report.product_uniqueness_report is None


@pytest.mark.asyncio
async def test_passive_probes_ignore_spa_soft_404_html_pages() -> None:
    soft_404_html = "<!doctype html><html><head><title>404 - Page Not Found</title></head><body>App Shell</body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(
                200,
                headers={
                    "content-type": "text/html",
                    "strict-transport-security": "max-age=31536000; includeSubDomains",
                    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                    "x-frame-options": "DENY",
                    "set-cookie": "session=ok; HttpOnly; Secure; SameSite=Lax",
                },
                text="<html><body>Clean app</body></html>",
            )
        # Return 200 HTML soft-404 for every probe path including /.env, /.git/config, /swagger.json, /api-docs.
        return httpx.Response(200, headers={"content-type": "text/html"}, text=soft_404_html)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        report = await run_live_url_scan(
            "https://clean.example.com/",
            scan_id="scan-clean",
            http_client=client,
            resolver=_public_resolver,
        )

    assert report.security_audit.findings == []
    assert report.security_audit.grade == SecurityGrade.A
    assert report.security_audit.security_score == 100.0
