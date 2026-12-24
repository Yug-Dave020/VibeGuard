"""Unit and integration tests for Phase 3 LLM Semantic Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from scanner_semantic.dedup import deduplicate_static_and_semantic
from scanner_semantic.llm_client import batch_context_slices, create_auditor_client
from scanner_semantic.main import run_semantic_security_audit_async
from scanner_semantic.remediation import enrich_findings_remediation
from scanner_semantic.slicer import ContextSlice, build_context_slices

from shared.schemas.finding import Finding, LineRange, Severity


def test_smart_context_slicer_targets_high_risk_surfaces_and_strips_noise(tmp_path: Path) -> None:
    # High-risk route handler with comments and inline SVG noise.
    route_file = tmp_path / "app" / "api" / "orders" / "route.ts"
    route_file.parent.mkdir(parents=True)
    route_file.write_text(
        "// Top-level banner comment\n"
        "import { prisma } from '@/lib/db';\n"
        "/* Multi-line\n"
        "   noisy comment */\n"
        "export async function PATCH(req: Request) {\n"
        "  const body = await req.json();\n"
        "  const icon = '<svg viewBox=\"0 0 24 24\"><path d=\"M0 0\"/></svg>';\n"
        "  return prisma.order.update({ where: { id: body.id }, data: body });\n"
        "}\n",
        encoding="utf-8",
    )

    # High-risk Python auth file with docstring and comments.
    auth_file = tmp_path / "auth.py"
    auth_file.write_text(
        '"""Auth module docstring to strip."""\n'
        "# inline comment\n"
        "def verify_admin(user):\n"
        "    return user.role == 'admin'\n",
        encoding="utf-8",
    )

    # Low-risk UI component and ignored test file should not be selected.
    ui_file = tmp_path / "components" / "Footer.tsx"
    ui_file.parent.mkdir(parents=True)
    ui_file.write_text("export function Footer() { return <footer>Hi</footer>; }\n", encoding="utf-8")

    ignored_test = tmp_path / "app" / "api" / "orders" / "route.test.ts"
    ignored_test.write_text("expect(1).toBe(1);\n", encoding="utf-8")

    slices = build_context_slices(tmp_path)
    paths = [s.rel_path for s in slices]

    assert paths == ["app/api/orders/route.ts", "auth.py"]
    route_slice = slices[0]
    assert route_slice.surface_type == "api_route"
    assert "Top-level banner comment" not in route_slice.numbered_content
    assert "noisy comment" not in route_slice.numbered_content
    assert "<svg" not in route_slice.numbered_content
    # Exact 1-indexed line number (line 8) must remain intact after comment stripping.
    assert "8 |   return prisma.order.update" in route_slice.numbered_content

    auth_slice = slices[1]
    assert "Auth module docstring" not in auth_slice.numbered_content
    assert "3 | def verify_admin(user):" in auth_slice.numbered_content


@pytest.mark.asyncio
@pytest.mark.parametrize("provider", ["anthropic", "openai", "groq", "gemini"])
async def test_multi_provider_llm_clients_parse_structured_logic_findings(
    tmp_path: Path,
    provider: str,
) -> None:
    route_file = tmp_path / "app" / "api" / "orders" / "route.ts"
    route_file.parent.mkdir(parents=True)
    route_file.write_text(
        "import { prisma } from '@/lib/db';\n"
        "export async function PATCH(req: Request) {\n"
        "  const body = await req.json();\n"
        "  return prisma.order.update({ where: { id: body.id }, data: body });\n"
        "}\n",
        encoding="utf-8",
    )

    structured_payload = {
        "findings": [
            {
                "title": "IDOR & Mass Assignment on Order Update",
                "cwe": "CWE-639",
                "severity": "CRITICAL",
                "source_file": "app/api/orders/route.ts",
                "start_line": 4,
                "end_line": 4,
                "evidence": "prisma.order.update({ where: { id: body.id }, data: body })",
                "attack_scenario": (
                    "1. Authenticate as a regular user.\n"
                    "2. Send PATCH /api/orders with another user's order id and status='paid'.\n"
                    "3. Order is overwritten because neither ownership nor allowed fields are checked."
                ),
                "remediation_strategy": "Scope where clause to userId from session and allowlist mutable fields via Zod.",
                "fix_prompt": (
                    "In app/api/orders/route.ts line 4, verify the session user, filter prisma.order.update "
                    "by { id: parsed.id, userId: session.user.id }, and parse body with an explicit Zod schema."
                ),
            },
            # Hallucinated file path must be filtered out automatically.
            {
                "title": "Hallucinated Finding",
                "cwe": "CWE-639",
                "severity": "HIGH",
                "source_file": "nonexistent/fake.ts",
                "start_line": 1,
                "end_line": 1,
                "evidence": "fake",
                "attack_scenario": "fake",
                "remediation_strategy": "fake",
                "fix_prompt": "fake",
            },
        ]
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if provider == "anthropic":
            assert request.headers["x-api-key"] == "test-key"
            body = json.loads(request.content)
            assert body["tool_choice"]["name"] == "submit_security_findings"
            return httpx.Response(
                200,
                json={"content": [{"type": "tool_use", "name": "submit_security_findings", "input": structured_payload}]},
            )
        if provider == "openai":
            assert str(request.url) == "https://api.openai.com/v1/chat/completions"
            assert request.headers["authorization"] == "Bearer test-key"
            body = json.loads(request.content)
            assert body["response_format"]["type"] == "json_schema"
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": json.dumps(structured_payload)}}]},
            )
        if provider == "groq":
            assert str(request.url) == "https://api.groq.com/openai/v1/chat/completions"
            assert request.headers["authorization"] == "Bearer test-key"
            body = json.loads(request.content)
            assert body["model"] == "llama-3.3-70b-versatile"
            assert body["response_format"]["type"] == "json_object"
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": json.dumps(structured_payload)}}]},
            )
        assert request.headers["x-goog-api-key"] == "test-key"
        body = json.loads(request.content)
        assert body["generationConfig"]["responseMimeType"] == "application/json"
        return httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": json.dumps(structured_payload)}]}}]},
        )

    slices = build_context_slices(tmp_path)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        auditor = create_auditor_client(provider, "test-key", http_client=client)
        findings = await auditor.audit_slices(slices)

    assert len(findings) == 1
    assert findings[0].category == "semantic_logic"
    assert findings[0].cwe == "CWE-639"
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].source_file == "app/api/orders/route.ts"
    assert "PATCH /api/orders" in findings[0].attack_scenario


@pytest.mark.asyncio
async def test_openai_provider_honors_custom_llm_base_url_for_groq(tmp_path: Path) -> None:
    route_file = tmp_path / "app" / "api" / "users" / "route.ts"
    route_file.parent.mkdir(parents=True)
    route_file.write_text("export async function POST(req: Request) { return req.json(); }\n", encoding="utf-8")

    captured_url = ""

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal captured_url
        captured_url = str(request.url)
        body = json.loads(request.content)
        assert body["response_format"]["type"] == "json_object"
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"findings": []}'}}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        findings, ran, slice_count = await run_semantic_security_audit_async(
            tmp_path,
            provider="openai",
            model="llama-3.3-70b-versatile",
            base_url="https://api.groq.com/openai/v1",
            api_key="gsk_test_123",
            http_client=client,
        )

    assert captured_url == "https://api.groq.com/openai/v1/chat/completions"
    assert findings == []
    assert ran is True
    assert slice_count == 1


@pytest.mark.asyncio
async def test_semantic_audit_degrades_gracefully_without_api_key(tmp_path: Path) -> None:
    route_file = tmp_path / "app" / "api" / "ping" / "route.ts"
    route_file.parent.mkdir(parents=True)
    route_file.write_text("export async function POST() { return new Response('ok'); }\n", encoding="utf-8")

    findings, ran, slice_count = await run_semantic_security_audit_async(tmp_path, api_key="")
    assert findings == []
    assert ran is False
    assert slice_count == 1


def test_dedup_collapses_overlapping_static_and_semantic_findings_within_5_lines() -> None:
    static_finding = Finding(
        title="Missing Route Auth: POST",
        category="static_analysis",
        cwe="CWE-306",
        severity=Severity.HIGH,
        source_file="app/api/orders/route.ts",
        line_range=LineRange(start=10, end=13),
        evidence="Handler mutates DB without auth.\n> 10 | export async function POST(req: Request) {",
        remediation_strategy="Check session.",
        fix_prompt="Add auth check.",
    )
    overlapping_semantic = Finding(
        title="Broken Function-Level Access Control on Orders",
        category="semantic_logic",
        cwe="CWE-285",
        severity=Severity.CRITICAL,
        source_file="app/api/orders/route.ts",
        line_range=LineRange(start=14, end=16),
        evidence="prisma.order.create called without verifying admin role.",
        attack_scenario="1. Send POST /api/orders unauthenticated.\n2. Create arbitrary orders.",
        remediation_strategy="Require authenticated admin role.",
        fix_prompt=(
            "In app/api/orders/route.ts lines 10-16, call getServerSession() and verify "
            "session.user.role === 'admin' before executing prisma.order.create."
        ),
    )
    distinct_semantic = Finding(
        title="Mass Assignment on User Update",
        category="semantic_logic",
        cwe="CWE-915",
        severity=Severity.HIGH,
        source_file="app/api/orders/route.ts",
        line_range=LineRange(start=40, end=42),
        evidence="prisma.user.update({ data: body })",
        attack_scenario="1. Send role='admin' in PATCH body.\n2. Escalate privileges.",
        remediation_strategy="Allowlist editable fields.",
        fix_prompt="In app/api/orders/route.ts lines 40-42, validate body with Zod.",
    )

    merged = deduplicate_static_and_semantic(
        [static_finding],
        [overlapping_semantic, distinct_semantic],
        line_tolerance=5,
    )

    assert len(merged) == 2
    collapsed = merged[0]
    assert collapsed.severity == Severity.CRITICAL
    assert "> 10 |" in collapsed.evidence
    assert "POST /api/orders unauthenticated" in collapsed.attack_scenario
    assert "getServerSession()" in collapsed.fix_prompt

    enriched = enrich_findings_remediation(merged)
    assert all(f.attack_scenario.strip() for f in enriched)
    assert all(f.source_file in f.fix_prompt for f in enriched)


def test_batch_context_slices_respects_budget_and_priority_order() -> None:
    slices = [
        ContextSlice("actions/update.ts", "state_mutation", priority=4, line_count=50, numbered_content="x" * 3500),
        ContextSlice("app/api/orders/route.ts", "api_route", priority=1, line_count=50, numbered_content="a" * 4000),
        ContextSlice("middleware.ts", "auth_config", priority=2, line_count=50, numbered_content="b" * 4000),
        ContextSlice("supabase/migrations/001.sql", "db_migration_or_schema", priority=3, line_count=50, numbered_content="c" * 4000),
    ]

    batches = batch_context_slices(slices, max_batch_chars=8_500)
    assert len(batches) == 2
    assert [s.rel_path for s in batches[0]] == ["app/api/orders/route.ts", "middleware.ts"]
    assert [s.rel_path for s in batches[1]] == ["supabase/migrations/001.sql", "actions/update.ts"]
    assert all(sum(s.char_count for s in batch) <= 8_500 for batch in batches)


@pytest.mark.asyncio
async def test_groq_batched_audit_retries_429_and_paces_between_batches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleep_calls: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleep_calls.append(seconds)

    monkeypatch.setattr("scanner_semantic.llm_client.asyncio.sleep", fake_sleep)

    slices = [
        ContextSlice("app/api/orders/route.ts", "api_route", priority=1, line_count=10, numbered_content="a" * 6000),
        ContextSlice("app/api/users/route.ts", "api_route", priority=1, line_count=10, numbered_content="b" * 6000),
    ]
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        assert len(request.content) < 16_000
        # Batch 1 exhausts all 3 retries (4 calls total) without Retry-After -> exponential backoff 5s, 10s, 20s.
        if call_count <= 4:
            return httpx.Response(429, json={"error": {"message": "Rate limit reached"}})
        # Batch 2 hits 429 once with Retry-After: 7, then succeeds on retry.
        if call_count == 5:
            return httpx.Response(429, headers={"Retry-After": "7"}, json={"error": {"message": "TPM limit"}})
        payload = {
            "findings": [
                {
                    "title": "IDOR on User Profile",
                    "cwe": "CWE-639",
                    "severity": "HIGH",
                    "source_file": "app/api/users/route.ts",
                    "start_line": 4,
                    "end_line": 6,
                    "evidence": "prisma.user.findUnique({ where: { id } })",
                    "attack_scenario": "1. Change user id param.\n2. Read victim profile.",
                    "remediation_strategy": "Verify session user matches requested id.",
                    "fix_prompt": "In app/api/users/route.ts lines 4-6, enforce session.user.id === id.",
                }
            ]
        }
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(payload)}}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        auditor = create_auditor_client(
            "openai",
            "gsk_test",
            model="openai/gpt-oss-120b",
            base_url="https://api.groq.com/openai/v1",
            http_client=client,
        )
        findings = await auditor.audit_slices(slices)

    assert call_count == 6
    assert sleep_calls == [5.0, 10.0, 20.0, 2.0, 7.0]
    assert len(findings) == 1
    assert findings[0].title == "IDOR on User Profile"
    assert findings[0].source_file == "app/api/users/route.ts"


@pytest.mark.asyncio
async def test_per_item_sanitization_skips_malformed_entries_and_keeps_valid_findings() -> None:
    slices = [
        ContextSlice("app/api/orders/route.ts", "api_route", priority=1, line_count=20, numbered_content="1 | code"),
    ]
    mixed_payload = {
        "findings": [
            "remediation_strategy",
            {"title": "Incomplete dict missing required fields"},
            {
                "title": "Mass Assignment on Order Create",
                "cwe": "CWE-915: Mass Assignment",
                "severity": "high",
                "source_file": "app/api/orders/route.ts",
                "start_line": 8,
                "end_line": 10,
                "evidence": "prisma.order.create({ data: body })",
                "attack_scenario": "1. Inject role='admin' into body.\n2. Persist privileged field.",
                "remediation_strategy": "Allowlist fields with Zod.",
                "fix_prompt": "In app/api/orders/route.ts lines 8-10, parse body with Zod before create().",
            },
        ]
    }

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body["response_format"] == {"type": "json_object"}
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(mixed_payload)}}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        auditor = create_auditor_client(
            "openai",
            "gsk_test",
            model="openai/gpt-oss-120b",
            base_url="https://api.groq.com/openai/v1",
            http_client=client,
        )
        findings = await auditor.audit_slices(slices)

    assert len(findings) == 1
    assert findings[0].title == "Mass Assignment on Order Create"
    assert findings[0].cwe == "CWE-915"
    assert findings[0].severity == Severity.HIGH
