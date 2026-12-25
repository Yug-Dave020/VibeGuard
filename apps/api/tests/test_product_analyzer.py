"""Unit tests for Mode C (Phase 4) Product Viability & Uniqueness Analyzer."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from scanner_semantic.product_analyzer import (
    analyze_repo_product_uniqueness,
    parse_product_report,
)
from scanner_semantic.product_digest import build_repo_product_digest

from shared.schemas.finding import ScanReport, ScanStatus


def test_build_repo_product_digest_is_compact_and_covers_docs_tree_manifests_and_ui(
    tmp_path: Path,
) -> None:
    (tmp_path / "README.md").write_text(
        "# HireVault\n\n![badge](https://img.shields.io/badge/x-y-blue)\n\n"
        "AI-assisted job application tracker with tailored CV generation.\n",
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "hirevault-web",
                "scripts": {"dev": "next dev", "build": "next build"},
                "dependencies": {"next": "14.2.35", "react": "18.3.1", "framer-motion": "11.0.0"},
            }
        ),
        encoding="utf-8",
    )
    page_file = tmp_path / "app" / "page.tsx"
    page_file.parent.mkdir(parents=True)
    page_file.write_text("export default function Page() { return <main>HireVault</main>; }\n", encoding="utf-8")

    # Ignored directory must not bloat the digest.
    nm_file = tmp_path / "node_modules" / "pkg" / "index.js"
    nm_file.parent.mkdir(parents=True)
    nm_file.write_text("console.log('ignored');\n", encoding="utf-8")

    digest = build_repo_product_digest(tmp_path, max_total_chars=8_500)
    assert len(digest) <= 8_500
    assert "=== README ===" in digest
    assert "=== DIRECTORY TREE ===" in digest
    assert "=== DEPENDENCY MANIFESTS ===" in digest
    assert "=== REPRESENTATIVE ROUTES & UI ===" in digest
    assert "HireVault" in digest
    assert "node_modules" not in digest
    assert "img.shields.io" not in digest


def test_parse_product_report_enforces_deterministic_security_score_and_bounds() -> None:
    raw = {
        "meaningfulness_score": 115,
        "uniqueness_score": -10,
        "modernity_score": "78.6",
        # Even if an LLM hallucinates a security score, backend score must win.
        "security_posture_score": 99,
        "verdict": (
            "Sentence one. Sentence two! Sentence three? Sentence four should be trimmed."
        ),
        "strengths": ["  Strong state isolation  ", "", "Strong state isolation", 123],
        "market_risks": ["Generic hero copy", "Missing error boundaries"],
    }

    report = parse_product_report(raw, security_score=41.6)
    assert report is not None
    assert report.meaningfulness_score == 100
    assert report.uniqueness_score == 0
    assert report.modernity_score == 79
    assert report.security_posture_score == 42
    assert "Sentence four" not in report.verdict
    assert report.strengths == ["Strong state isolation"]
    assert report.market_risks == ["Generic hero copy", "Missing error boundaries"]


def test_parse_product_report_returns_none_on_malformed_payload() -> None:
    assert parse_product_report(None, security_score=80.0) is None
    assert parse_product_report({"verdict": ""}, security_score=80.0) is None


@pytest.mark.asyncio
async def test_analyze_repo_product_uniqueness_uses_groq_json_object_and_wires_security_score(
    tmp_path: Path,
) -> None:
    (tmp_path / "README.md").write_text("# DemoApp\nCustom invoice automation workbench.\n", encoding="utf-8")

    llm_response = {
        "meaningfulness_score": 82,
        "uniqueness_score": 67,
        "modernity_score": 88,
        "verdict": "Solves a concrete invoicing workflow with thoughtful UX polish.",
        "strengths": ["Clean Next.js App Router architecture", "Fast keyboard triage"],
        "market_risks": ["Missing billing webhook retries"],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://api.groq.com/openai/v1/chat/completions"
        body = json.loads(request.content)
        assert body["response_format"] == {"type": "json_object"}
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(llm_response)}}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        report = await analyze_repo_product_uniqueness(
            tmp_path,
            security_score=63.4,
            provider="openai",
            model="openai/gpt-oss-120b",
            base_url="https://api.groq.com/openai/v1",
            api_key="gsk_test",
            http_client=client,
        )

    assert report is not None
    assert report.meaningfulness_score == 82
    assert report.uniqueness_score == 67
    assert report.modernity_score == 88
    assert report.security_posture_score == 63
    assert report.strengths == ["Clean Next.js App Router architecture", "Fast keyboard triage"]


@pytest.mark.asyncio
async def test_analyze_repo_product_uniqueness_degrades_gracefully_on_missing_key_or_provider_error(
    tmp_path: Path,
) -> None:
    (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")

    # 1. Missing API key returns None without raising.
    no_key_report = await analyze_repo_product_uniqueness(tmp_path, security_score=90.0, api_key="")
    assert no_key_report is None

    # 2. Provider 500 error returns None without raising.
    def error_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="Internal Server Error")

    async with httpx.AsyncClient(transport=httpx.MockTransport(error_handler)) as client:
        err_report = await analyze_repo_product_uniqueness(
            tmp_path,
            security_score=90.0,
            provider="openai",
            model="openai/gpt-oss-120b",
            base_url="https://api.groq.com/openai/v1",
            api_key="gsk_test",
            http_client=client,
        )
    assert err_report is None

    # 3. ScanReport remains backward-compatible with product_uniqueness_report=None.
    legacy = ScanReport(target="https://example.com", status=ScanStatus.COMPLETED)
    assert legacy.product_uniqueness_report is None
