"""Async Live URL Scanner orchestrator (Mode A)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

import httpx
from scanner_semantic.main import analyze_url_product_uniqueness
from scanner_semantic.remediation import enrich_findings_remediation
from security.ssrf import (
    DNSResolver,
    default_dns_resolver,
    ssrf_safe_get,
    validate_and_resolve_url,
)

from app.scanner.headers import audit_http_posture
from app.scanner.js_scraper import scrape_and_scan_js_bundles
from app.scanner.probes import run_passive_probes
from shared.schemas.finding import (
    Finding,
    ScanReport,
    ScanStatus,
    SecurityAuditReport,
)
from shared.schemas.scoring import SEVERITY_SORT_ORDER, compute_security_scores

ProgressCallback = Callable[[str, int, str], Awaitable[None]]

_DEFAULT_HEADERS = {
    "User-Agent": "VibeGuard-Scanner/0.1 (+https://github.com/vibeguard)",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    # Benign non-routable probe origin to detect unsafe Origin reflection in CORS responses.
    "Origin": "https://vibeguard-cors-probe.invalid",
}


async def _noop_progress(step: str, progress: int, message: str) -> None:
    _ = (step, progress, message)


async def run_live_url_scan(
    target_url: str,
    scan_id: str,
    *,
    on_progress: ProgressCallback | None = None,
    http_client: httpx.AsyncClient | None = None,
    resolver: DNSResolver = default_dns_resolver,
) -> ScanReport:
    """Execute Mode A live URL security scan and return a unified ScanReport."""
    emit = on_progress or _noop_progress
    created_at = datetime.now(UTC)

    await emit("ssrf_check", 10, f"Resolving DNS and validating {target_url} against SSRF blocklist...")
    resolved = await validate_and_resolve_url(target_url, resolver=resolver)

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(
        timeout=httpx.Timeout(connect=8.0, read=12.0, write=8.0, pool=8.0),
        headers=_DEFAULT_HEADERS,
    )

    try:
        await emit("http_posture", 30, f"Fetching {resolved.hostname} and auditing HTTP headers, CORS & cookies...")
        landing_resp = await ssrf_safe_get(
            client,
            resolved.url,
            headers=_DEFAULT_HEADERS,
            max_bytes=2_000_000,
            resolver=resolver,
        )
        posture_findings = audit_http_posture(landing_resp.url, landing_resp.headers)

        await emit("js_bundles", 55, "Discovering linked client JS chunks and scanning for exposed secrets...")
        secret_findings, bundle_count = await scrape_and_scan_js_bundles(
            client,
            landing_resp.text,
            landing_resp.url,
            resolver=resolver,
        )
        await emit(
            "js_bundles",
            70,
            f"Scanned {bundle_count} JS bundle(s); found {len(secret_findings)} secret exposure finding(s).",
        )

        await emit("passive_probes", 85, "Running read-only passive probes (/.env, /.git/config, /swagger.json, /api-docs)...")
        probe_findings = await run_passive_probes(client, landing_resp.url, resolver=resolver)

        await emit("scoring", 95, "Calculating security grade and assembling unified ScanReport...")
        all_findings: list[Finding] = enrich_findings_remediation(
            posture_findings + secret_findings + probe_findings
        )
        all_findings.sort(key=lambda f: (SEVERITY_SORT_ORDER[f.severity], f.category, f.source_file))

        security_score, risk_score, grade, summary = compute_security_scores(all_findings)
        product_report = await analyze_url_product_uniqueness(
            landing_resp.url,
            landing_resp.text,
            security_score=security_score,
        )

        return ScanReport(
            scan_id=scan_id,
            target=landing_resp.url,
            status=ScanStatus.COMPLETED,
            created_at=created_at,
            completed_at=datetime.now(UTC),
            security_audit=SecurityAuditReport(
                overall_risk_score=risk_score,
                security_score=security_score,
                grade=grade,
                summary=summary,
                findings=all_findings,
            ),
            product_uniqueness_report=product_report,
        )
    finally:
        if owns_client:
            await client.aclose()
