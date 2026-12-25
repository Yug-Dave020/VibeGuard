"""Mode B Static Repository & Archive Scanner orchestrator.

Combines isolated read-only ingestion, Semgrep OSS / fallback static rulepacks,
source secret/entropy scanning, and async npm/PyPI slopsquatting checks.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path

import httpx
from scanner_semantic.dedup import deduplicate_static_and_semantic
from scanner_semantic.main import (
    analyze_repo_product_uniqueness,
    run_semantic_security_audit_async,
)
from scanner_semantic.remediation import enrich_findings_remediation
from trivy_scanner import run_trivy_fs_scan

from scanner_static.ingest import isolated_workspace
from scanner_static.registry import validate_repo_dependencies
from scanner_static.rule_fallback import iter_source_files, run_fallback_static_rules
from scanner_static.secrets import scan_text_for_secrets
from scanner_static.semgrep_runner import extract_code_snippet, run_semgrep_scan
from shared.schemas.finding import (
    Finding,
    ScanReport,
    ScanStatus,
    SecurityAuditReport,
)
from shared.schemas.scoring import SEVERITY_SORT_ORDER, compute_security_scores

ProgressCallback = Callable[[str, int, str], Awaitable[None]]

_SECRET_SCAN_EXTENSIONS: frozenset[str] = frozenset(
    {".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".sql", ".json", ".yaml", ".yml", ".env"}
)
_IGNORED_SECRET_FILES: frozenset[str] = frozenset(
    {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock"}
)


async def _noop_progress(step: str, progress: int, message: str) -> None:
    _ = (step, progress, message)


def _scan_repo_secrets(repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for file_path in iter_source_files(repo_root, _SECRET_SCAN_EXTENSIONS):
        if file_path.name in _IGNORED_SECRET_FILES:
            continue
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel_path = file_path.relative_to(repo_root).as_posix()
        raw_findings = scan_text_for_secrets(content, source_file=rel_path)
        for finding in raw_findings:
            snippet = extract_code_snippet(
                file_path,
                finding.line_range.start,
                finding.line_range.end,
                context_lines=1,
            )
            if snippet and "\n" not in finding.evidence:
                # Attach redacted line context without exposing raw secrets.
                findings.append(finding.model_copy(update={"evidence": f"{finding.evidence}"}))
            else:
                findings.append(finding)
    return findings


def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    deduped: list[Finding] = []
    seen: set[tuple[str, str | None, int, str, str]] = set()
    for finding in findings:
        key = (
            finding.source_file,
            finding.cwe,
            finding.line_range.start,
            finding.category.lower(),
            finding.title.lower(),
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    return deduped


async def scan_extracted_directory(
    repo_root: Path,
    *,
    scan_id: str,
    target_label: str,
    on_progress: ProgressCallback | None = None,
    http_client: httpx.AsyncClient | None = None,
    rules_dir: Path | None = None,
) -> ScanReport:
    """Run static rulepacks, secret entropy, and registry checks on an isolated read-only directory."""
    emit = on_progress or _noop_progress
    created_at = datetime.now(UTC)

    await emit("semgrep", 30, "Running VibeGuard Semgrep rulepacks (Next.js, Supabase, Express/FastAPI)...")
    semgrep_findings, semgrep_available = await run_semgrep_scan(repo_root, rules_dir=rules_dir)
    fallback_findings = run_fallback_static_rules(repo_root)
    static_findings = _deduplicate_findings(semgrep_findings + fallback_findings)
    engine_label = "Semgrep OSS + static rules" if semgrep_available else "built-in static rule engine"
    await emit("semgrep", 50, f"Completed {engine_label}: {len(static_findings)} code finding(s).")

    await emit("secrets", 65, "Scanning source files for hardcoded credentials and high-entropy secrets...")
    secret_findings = _scan_repo_secrets(repo_root)

    await emit("registry", 76, "Validating package.json and requirements.txt against npm & PyPI registries...")
    registry_findings, dep_count = await validate_repo_dependencies(repo_root, http_client=http_client)
    await emit(
        "registry",
        82,
        f"Audited {dep_count} dependency package(s); flagged {len(registry_findings)} supply-chain anomaly(s).",
    )

    await emit("trivy", 84, "Running Trivy filesystem scan for dependency CVEs and IaC misconfigurations...")
    trivy_findings, trivy_available = await run_trivy_fs_scan(repo_root)
    if trivy_available:
        await emit("trivy", 88, f"Trivy scan completed: {len(trivy_findings)} CVE/IaC finding(s).")
    else:
        await emit("trivy", 88, "Trivy binary unavailable locally; continuing with static + registry results.")

    await emit("semantic", 92, "Slicing high-risk routes/auth/DB surfaces for LLM semantic logic audit...")
    semantic_findings, llm_ran, slice_count = await run_semantic_security_audit_async(repo_root)
    if llm_ran:
        await emit(
            "semantic",
            95,
            f"Semantic audit inspected {slice_count} high-risk file(s); found {len(semantic_findings)} logic finding(s).",
        )
    else:
        await emit(
            "semantic",
            95,
            f"Prepared {slice_count} high-risk slice(s); semantic LLM audit skipped (no LLM_API_KEY configured).",
        )

    await emit("scoring", 98, "Deduplicating findings, generating attack scenarios & fix prompts, and scoring...")
    static_combined = _deduplicate_findings(static_findings + secret_findings + registry_findings + trivy_findings)
    all_findings = deduplicate_static_and_semantic(static_combined, semantic_findings, line_tolerance=5)
    all_findings = enrich_findings_remediation(all_findings)
    all_findings.sort(key=lambda f: (SEVERITY_SORT_ORDER[f.severity], f.category, f.source_file, f.line_range.start))

    security_score, risk_score, grade, summary = compute_security_scores(all_findings)

    await emit("product", 99, "Assessing product viability, uniqueness, and UX modernity (Mode C)...")
    product_report = await analyze_repo_product_uniqueness(
        repo_root,
        security_score=security_score,
    )

    return ScanReport(
        scan_id=scan_id,
        target=target_label,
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


async def run_repo_static_scan(
    scan_id: str,
    target_label: str,
    *,
    repo_url: str | None = None,
    archive_bytes: bytes | None = None,
    on_progress: ProgressCallback | None = None,
    http_client: httpx.AsyncClient | None = None,
    rules_dir: Path | None = None,
) -> ScanReport:
    """Ingest a GitHub repo or ZIP into a read-only sandbox, scan it, and guarantee cleanup."""
    emit = on_progress or _noop_progress
    source_desc = repo_url if repo_url else f"ZIP archive ({target_label})"
    await emit("ingest", 12, f"Isolating {source_desc} into read-only ephemeral sandbox...")

    async with isolated_workspace(
        scan_id,
        repo_url=repo_url,
        archive_bytes=archive_bytes,
    ) as repo_root:
        return await scan_extracted_directory(
            repo_root,
            scan_id=scan_id,
            target_label=target_label,
            on_progress=emit,
            http_client=http_client,
            rules_dir=rules_dir,
        )


def run_static_scan(repo_path: Path) -> list[Finding]:
    """Synchronous static + secret scan helper for local directory inspection."""
    return _deduplicate_findings(run_fallback_static_rules(repo_path) + _scan_repo_secrets(repo_path))
