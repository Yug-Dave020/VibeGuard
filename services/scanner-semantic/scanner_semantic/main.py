"""Phase 3 semantic security auditor entrypoint and product analysis stub."""

from __future__ import annotations

import logging
import os
from pathlib import Path

import httpx

from scanner_semantic.llm_client import create_auditor_client, is_api_key_configured
from scanner_semantic.product_analyzer import (
    analyze_repo_product_uniqueness,
    analyze_url_product_uniqueness,
)
from scanner_semantic.slicer import build_context_slices
from shared.schemas.finding import Finding

logger = logging.getLogger(__name__)


def _extract_snippet_lines(file_path: Path, start_line: int, end_line: int, context: int = 2) -> str:
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    if not lines:
        return ""
    lo = max(1, start_line - context)
    hi = min(len(lines), max(end_line, start_line) + context)
    if hi - lo + 1 > 12:
        hi = lo + 11
    width = len(str(hi))
    rows: list[str] = []
    for line_no in range(lo, hi + 1):
        marker = ">" if start_line <= line_no <= end_line else " "
        rows.append(f"{marker} {line_no:>{width}} | {lines[line_no - 1][:220]}")
    return "\n".join(rows)


async def run_semantic_security_audit_async(
    repo_path: Path,
    *,
    provider: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[list[Finding], bool, int]:
    """Slice high-risk surfaces and run structured multi-provider LLM security auditing.

    Returns (findings, llm_executed, slice_count). Degrades gracefully when no LLM API key
    is configured or when an upstream provider request fails.
    """
    slices = build_context_slices(repo_path)
    if not slices:
        return [], False, 0

    resolved_key = api_key if api_key is not None else os.getenv("LLM_API_KEY", "")
    if not is_api_key_configured(resolved_key):
        logger.info("LLM_API_KEY not configured; skipping semantic security audit (%d slices ready).", len(slices))
        return [], False, len(slices)

    resolved_provider = (provider or os.getenv("LLM_PROVIDER", "openai")).strip().lower()
    resolved_model = model if model is not None else os.getenv("LLM_MODEL", "")
    resolved_base_url = base_url if base_url is not None else os.getenv("LLM_BASE_URL", "")

    try:
        client = create_auditor_client(
            resolved_provider,
            resolved_key,
            model=resolved_model,
            base_url=resolved_base_url or None,
            http_client=http_client,
        )
        raw_findings = await client.audit_slices(slices)
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("Semantic LLM audit (%s) failed; degrading gracefully: %s", resolved_provider, exc)
        return [], False, len(slices)

    enriched: list[Finding] = []
    repo_resolved = repo_path.resolve()
    for finding in raw_findings:
        candidate = (repo_resolved / finding.source_file).resolve()
        snippet = ""
        try:
            candidate.relative_to(repo_resolved)
            if candidate.is_file():
                snippet = _extract_snippet_lines(candidate, finding.line_range.start, finding.line_range.end)
        except ValueError:
            snippet = ""

        if snippet and "|" not in finding.evidence:
            enriched.append(finding.model_copy(update={"evidence": f"{finding.evidence}\n{snippet}"}))
        else:
            enriched.append(finding)

    return enriched, True, len(slices)


__all__ = [
    "analyze_repo_product_uniqueness",
    "analyze_url_product_uniqueness",
    "run_semantic_security_audit_async",
]
