"""Mode C (Phase 4): Product Viability & Uniqueness Analyzer.

Evaluates structural depth, original IP, and UX modernity from compact digests using
the hardened multi-provider LLM client, while deterministically injecting the backend
security posture score from Phase 2 + Phase 3 audits.
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Any

import httpx

from scanner_semantic.llm_client import create_auditor_client, is_api_key_configured
from scanner_semantic.product_digest import (
    build_live_url_product_digest,
    build_repo_product_digest,
)
from shared.schemas.finding import ProductUniquenessReport

logger = logging.getLogger(__name__)

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")

_PRODUCT_JSON_EXAMPLE = (
    '{"meaningfulness_score":74,"uniqueness_score":52,"modernity_score":78,'
    '"verdict":"Solves a concrete workflow problem with clean full-stack architecture, '
    'though several UI flows still resemble default SaaS templates. Adding domain-specific '
    'automation and richer error boundaries would significantly strengthen differentiation.",'
    '"strengths":["Clear separation between API worker orchestration and UI state",'
    '"Responsive dark-mode layout with accessible keyboard controls"],'
    '"market_risks":["Scan history lives only in ephemeral Redis keys, so users lose prior reports after TTL expiry — Mitigation: persist completed ScanReport snapshots in PostgreSQL with shareable permalinks",'
    '"Single-tenant anonymous sessions limit repeat team workflows — Mitigation: add optional GitHub OAuth and saved workspace watchlists"]}'
)

PRODUCT_SYSTEM_PROMPT = f"""You are VibeGuard's principal product & engineering reviewer.
Analyze the provided application digest strictly for PRODUCT VIABILITY, ORIGINALITY, and UX MODERNITY.
Do NOT evaluate or mention security vulnerabilities (security posture is computed separately by the backend).

Score each rubric dimension honestly from 0 to 100:
1. meaningfulness_score (0-100): Does the project solve an actual user problem with coherent business logic and multi-step value, or is it a trivial API wrapper / toy template?
2. uniqueness_score (0-100): Does it present novel UI paradigms, custom workflows, or distinct original IP, or is it an undifferentiated fork of common AI boilerplate?
3. modernity_score (0-100): Evaluates state management, loading architectures, error boundaries, accessible UI components, responsive layout stability, and overall polish.

Output requirements:
- verdict: Concise executive evaluation in AT MOST 3 sentences.
- strengths: 2 to 5 concise bullets citing notable implementations and engineering wins grounded in the digest.
- market_risks: 2 to 5 specific, actionable bullets grounded in concrete architectural, UX, or workflow gaps observed in the digest. Each item MUST include a brief mitigation hint formatted as "<specific gap or bottleneck> — Mitigation: <concrete next step>". Never output vague platitudes such as "competition exists", "crowded market", or "needs marketing".

Return ONLY a valid JSON object matching this exact shape:
{_PRODUCT_JSON_EXAMPLE}
"""


def _product_json_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "meaningfulness_score",
            "uniqueness_score",
            "modernity_score",
            "verdict",
            "strengths",
            "market_risks",
        ],
        "properties": {
            "meaningfulness_score": {"type": "integer"},
            "uniqueness_score": {"type": "integer"},
            "modernity_score": {"type": "integer"},
            "verdict": {"type": "string"},
            "strengths": {"type": "array", "items": {"type": "string"}},
            "market_risks": {"type": "array", "items": {"type": "string"}},
        },
    }


def _clamp_score(raw: object, default: int = 50) -> int:
    if isinstance(raw, bool):
        return default
    if isinstance(raw, (int, float)):
        return max(0, min(100, round(raw)))
    if isinstance(raw, str):
        try:
            return max(0, min(100, round(float(raw.strip()))))
        except ValueError:
            return default
    return default


def _limit_sentences(text: str, max_sentences: int = 3) -> str:
    cleaned = " ".join(text.split()).strip()
    if not cleaned:
        return ""
    sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(cleaned) if s.strip()]
    return " ".join(sentences[:max_sentences])


def _clean_string_list(raw: object, max_items: int = 6) -> list[str]:
    if not isinstance(raw, list):
        return []
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            continue
        text = " ".join(item.split()).strip()
        if not text:
            continue
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(text)
        if len(cleaned) >= max_items:
            break
    return cleaned


def parse_product_report(
    raw_json: object,
    *,
    security_score: float,
) -> ProductUniquenessReport | None:
    """Validate LLM product JSON and inject deterministic backend security_posture_score."""
    if not isinstance(raw_json, dict):
        return None

    verdict_raw = raw_json.get("verdict")
    if not isinstance(verdict_raw, str) or not verdict_raw.strip():
        return None

    verdict = _limit_sentences(verdict_raw, max_sentences=3)
    if not verdict:
        return None

    # Always use the deterministic Phase 2 + Phase 3 security score—never trust LLM guesses.
    deterministic_security = max(0, min(100, round(security_score)))

    return ProductUniquenessReport(
        meaningfulness_score=_clamp_score(raw_json.get("meaningfulness_score")),
        uniqueness_score=_clamp_score(raw_json.get("uniqueness_score")),
        modernity_score=_clamp_score(raw_json.get("modernity_score")),
        security_posture_score=deterministic_security,
        verdict=verdict,
        strengths=_clean_string_list(raw_json.get("strengths")),
        market_risks=_clean_string_list(raw_json.get("market_risks")),
    )


async def _run_product_analysis_on_digest(
    digest: str,
    *,
    security_score: float,
    provider: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> ProductUniquenessReport | None:
    if not digest.strip():
        return None

    resolved_key = api_key if api_key is not None else os.getenv("LLM_API_KEY", "")
    if not is_api_key_configured(resolved_key):
        return None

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
        raw_json = await client.invoke_json_with_retry(
            PRODUCT_SYSTEM_PROMPT,
            f"Evaluate this application digest:\n\n{digest}",
            tool_name="submit_product_uniqueness_report",
            json_schema=_product_json_schema(),
        )
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("Mode C product analysis failed; degrading gracefully: %s", exc)
        return None

    if raw_json is None:
        return None

    return parse_product_report(raw_json, security_score=security_score)


async def analyze_repo_product_uniqueness(
    repo_root: Path,
    *,
    security_score: float,
    provider: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> ProductUniquenessReport | None:
    """Analyze a repository directory for product viability, uniqueness, and UX modernity."""
    digest = build_repo_product_digest(repo_root)
    return await _run_product_analysis_on_digest(
        digest,
        security_score=security_score,
        provider=provider,
        api_key=api_key,
        model=model,
        base_url=base_url,
        http_client=http_client,
    )


async def analyze_url_product_uniqueness(
    target_url: str,
    html: str,
    *,
    security_score: float,
    provider: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> ProductUniquenessReport | None:
    """Analyze a live web page HTML/UX digest for product viability and uniqueness."""
    digest = build_live_url_product_digest(target_url, html)
    return await _run_product_analysis_on_digest(
        digest,
        security_score=security_score,
        provider=provider,
        api_key=api_key,
        model=model,
        base_url=base_url,
        http_client=http_client,
    )
