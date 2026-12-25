"""Multi-provider structured LLM security auditor supporting Anthropic, OpenAI, and Gemini."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from abc import ABC, abstractmethod
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from scanner_semantic.slicer import ContextSlice
from shared.schemas.finding import Finding, LineRange, Severity

logger = logging.getLogger(__name__)

DEFAULT_MODELS: dict[str, str] = {
    "anthropic": "claude-3-5-sonnet-latest",
    "openai": "gpt-4o",
    "groq": "llama-3.3-70b-versatile",
    "gemini": "gemini-2.5-flash",
}

DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
DEFAULT_GROQ_BASE_URL = "https://api.groq.com/openai/v1"
DEFAULT_MAX_BATCH_CHARS = 24_000
GROQ_MAX_BATCH_CHARS = 10_000
DEFAULT_MAX_BATCHES = 5
DEFAULT_MAX_429_RETRIES = 3
DEFAULT_RETRY_BASE_SECONDS = 5.0
DEFAULT_RETRY_MAX_SECONDS = 30.0
DEFAULT_INTER_BATCH_DELAY_SECONDS = 2.0

_PLACEHOLDER_KEYS = frozenset({"", "your-api-key-here", "changeme", "none", "null"})

SYSTEM_PROMPT = """You are VibeGuard's principal application security auditor.
You are auditing pre-sliced, high-risk files from an AI-generated web application.
Focus strictly on high-signal LOGIC-LAYER vulnerabilities that static pattern scanners miss:
1. Insecure Direct Object References (IDOR, CWE-639): endpoints or server actions fetching/mutating records by user-supplied ID without verifying ownership against the authenticated user.
2. Broken Function-Level Access Control (BFLA, CWE-285 / CWE-862): admin, billing, moderation, or destructive actions missing role/permission checks.
3. Omitted Multi-Tenant Filters in ORM Queries (CWE-284 / CWE-639): Prisma, Drizzle, SQLAlchemy, or Supabase queries missing organizationId / tenantId / workspaceId scoping.
4. Mass-Assignment Vulnerabilities on ORM Schemas (CWE-915): passing raw req.json() / req.body / **payload directly into ORM create/update calls so attackers can overwrite privileged columns (role, isAdmin, plan, ownerId).

Strict grounding rules:
- Cite ONLY exact file paths and 1-indexed line numbers visible in the provided numbered slices.
- Never invent files, symbols, or line numbers. If no real logic flaws exist, return an empty findings array.
- For every finding, provide:
  - title: concise 3-6 word triage title (e.g., "IDOR on Order Update", "Mass Assignment on User Profile")
  - attack_scenario: clear step-by-step plain-English walkthrough (Step 1, Step 2, Step 3) of how an attacker exploits this exact endpoint/code.
  - fix_prompt: a copy-pasteable prompt for Cursor/Lovable/Bolt/Claude Dev naming the exact file, line range, bug logic, and required secure fix pattern.
"""


class SemanticFindingDraft(BaseModel):
    """Structured output contract enforced natively across Anthropic, OpenAI, and Gemini."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=3, max_length=120)
    cwe: str | None = Field(default=None, pattern=r"^CWE-\d+$")
    severity: Severity
    source_file: str = Field(..., min_length=1)
    start_line: int = Field(..., ge=1)
    end_line: int = Field(..., ge=1)
    evidence: str = Field(..., min_length=1)
    attack_scenario: str = Field(..., min_length=1)
    remediation_strategy: str = Field(..., min_length=1)
    fix_prompt: str = Field(..., min_length=1)


class SemanticAuditOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings: list[SemanticFindingDraft] = Field(default_factory=list)


def _openai_strict_schema() -> dict[str, Any]:
    """Build an OpenAI strict-mode compatible JSON schema (additionalProperties: false, all properties required)."""
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["findings"],
        "properties": {
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": [
                        "title",
                        "cwe",
                        "severity",
                        "source_file",
                        "start_line",
                        "end_line",
                        "evidence",
                        "attack_scenario",
                        "remediation_strategy",
                        "fix_prompt",
                    ],
                    "properties": {
                        "title": {"type": "string"},
                        "cwe": {"type": ["string", "null"]},
                        "severity": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
                        "source_file": {"type": "string"},
                        "start_line": {"type": "integer"},
                        "end_line": {"type": "integer"},
                        "evidence": {"type": "string"},
                        "attack_scenario": {"type": "string"},
                        "remediation_strategy": {"type": "string"},
                        "fix_prompt": {"type": "string"},
                    },
                },
            }
        },
    }


def _gemini_response_schema() -> dict[str, Any]:
    """Build a Gemini responseSchema payload without unsupported JSON Schema keywords."""
    return {
        "type": "OBJECT",
        "required": ["findings"],
        "properties": {
            "findings": {
                "type": "ARRAY",
                "items": {
                    "type": "OBJECT",
                    "required": [
                        "title",
                        "severity",
                        "source_file",
                        "start_line",
                        "end_line",
                        "evidence",
                        "attack_scenario",
                        "remediation_strategy",
                        "fix_prompt",
                    ],
                    "properties": {
                        "title": {"type": "STRING"},
                        "cwe": {"type": "STRING", "nullable": True},
                        "severity": {"type": "STRING", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
                        "source_file": {"type": "STRING"},
                        "start_line": {"type": "INTEGER"},
                        "end_line": {"type": "INTEGER"},
                        "evidence": {"type": "STRING"},
                        "attack_scenario": {"type": "STRING"},
                        "remediation_strategy": {"type": "STRING"},
                        "fix_prompt": {"type": "STRING"},
                    },
                },
            }
        },
    }


def build_user_prompt(slices: list[ContextSlice]) -> str:
    sections: list[str] = [
        (
            "Audit the following high-risk application files for IDOR, broken function-level access control, "
            "missing multi-tenant ORM filters, and mass-assignment vulnerabilities.\n"
        )
    ]
    for item in slices:
        sections.append(
            f"=== FILE: {item.rel_path} (surface: {item.surface_type}) ===\n"
            f"{item.numbered_content}\n"
        )
    return "\n".join(sections)


def _normalize_drafts_to_findings(
    drafts: list[SemanticFindingDraft],
    valid_paths: set[str],
) -> list[Finding]:
    """Convert validated LLM drafts into unified Finding objects, dropping hallucinated file paths."""
    normalized_lookup = {p.lower(): p for p in valid_paths}
    findings: list[Finding] = []

    for draft in drafts:
        cleaned_path = draft.source_file.strip().replace("\\", "/").lstrip("./")
        canonical_path = normalized_lookup.get(cleaned_path.lower())
        if canonical_path is None:
            # Drop hallucinated paths that do not exist in the sliced repository context.
            continue

        start = max(1, draft.start_line)
        end = max(start, draft.end_line)
        findings.append(
            Finding(
                title=draft.title.strip(),
                category="semantic_logic",
                cwe=draft.cwe,
                severity=draft.severity,
                source_file=canonical_path,
                line_range=LineRange(start=start, end=end),
                evidence=draft.evidence.strip(),
                attack_scenario=draft.attack_scenario.strip(),
                remediation_strategy=draft.remediation_strategy.strip(),
                fix_prompt=draft.fix_prompt.strip(),
            )
        )

    return findings


def batch_context_slices(
    slices: list[ContextSlice],
    *,
    max_batch_chars: int = GROQ_MAX_BATCH_CHARS,
    max_batches: int = DEFAULT_MAX_BATCHES,
) -> list[list[ContextSlice]]:
    """Pack priority-ordered slices into character-bounded batches to stay within provider TPM limits."""
    ordered = sorted(slices, key=lambda s: (s.priority, s.rel_path))
    batches: list[list[ContextSlice]] = []
    current_batch: list[ContextSlice] = []
    current_chars = 0
    per_slice_cap = max(500, max_batch_chars - 500)

    for item in ordered:
        bounded = item
        if item.char_count > per_slice_cap:
            truncated_text = item.numbered_content[:per_slice_cap] + "\n... [truncated for batch budget]"
            bounded = ContextSlice(
                rel_path=item.rel_path,
                surface_type=item.surface_type,
                priority=item.priority,
                line_count=item.line_count,
                numbered_content=truncated_text,
            )

        if current_batch and (current_chars + bounded.char_count > max_batch_chars):
            batches.append(current_batch)
            if len(batches) >= max_batches:
                return batches
            current_batch = []
            current_chars = 0

        current_batch.append(bounded)
        current_chars += bounded.char_count

    if current_batch and len(batches) < max_batches:
        batches.append(current_batch)

    return batches


def _deduplicate_batch_findings(findings: list[Finding]) -> list[Finding]:
    deduped: list[Finding] = []
    seen: set[tuple[str, str | None, int, str]] = set()
    for finding in findings:
        key = (
            finding.source_file.lower(),
            finding.cwe,
            finding.line_range.start,
            finding.title.lower(),
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    return deduped


_CWE_EXTRACT_RE = re.compile(r"CWE-\d+", re.IGNORECASE)

_GROQ_JSON_OBJECT_EXAMPLE = (
    '{"findings":[{"title":"IDOR on Order Update","cwe":"CWE-639","severity":"HIGH",'
    '"source_file":"app/api/orders/route.ts","start_line":12,"end_line":15,'
    '"evidence":"prisma.order.update({ where: { id: body.id }, data: body })",'
    '"attack_scenario":"1. Authenticate as user A.\\n2. Send PATCH with user B order id.\\n3. User B order is modified.",'
    '"remediation_strategy":"Verify record ownership against session.user.id before updating.",'
    '"fix_prompt":"In app/api/orders/route.ts lines 12-15, filter the update by userId: session.user.id."}]}'
)


def _coerce_finding_item(raw_item: dict[str, Any]) -> dict[str, Any]:
    """Normalize minor LLM formatting quirks (lowercase severity, verbose CWE strings) before validation."""
    item = dict(raw_item)
    if isinstance(item.get("severity"), str):
        item["severity"] = item["severity"].strip().upper()
    raw_cwe = item.get("cwe")
    if isinstance(raw_cwe, str):
        match = _CWE_EXTRACT_RE.search(raw_cwe)
        item["cwe"] = match.group(0).upper() if match else None
    elif raw_cwe is not None:
        item["cwe"] = None
    return item


def parse_sanitized_audit_output(raw_json: object, provider: str) -> SemanticAuditOutput:
    """Validate findings individually so one malformed entry never discards valid batch findings."""
    if isinstance(raw_json, list):
        raw_findings: object = raw_json
    elif isinstance(raw_json, dict):
        raw_findings = raw_json.get("findings", [])
    else:
        logger.warning("LLM provider '%s' returned non-object JSON (%s); skipping batch.", provider, type(raw_json).__name__)
        return SemanticAuditOutput(findings=[])

    if isinstance(raw_findings, dict):
        raw_findings = [raw_findings]
    if not isinstance(raw_findings, list):
        logger.warning("LLM provider '%s' returned non-list findings (%s); skipping batch.", provider, type(raw_findings).__name__)
        return SemanticAuditOutput(findings=[])

    valid_drafts: list[SemanticFindingDraft] = []
    for idx, item in enumerate(raw_findings):
        if not isinstance(item, dict):
            logger.warning(
                "Skipping malformed finding #%d from '%s': expected dict, got %s (%r).",
                idx,
                provider,
                type(item).__name__,
                str(item)[:80],
            )
            continue
        try:
            draft = SemanticFindingDraft.model_validate(_coerce_finding_item(item))
            valid_drafts.append(draft)
        except ValidationError as exc:
            logger.warning("Skipping invalid finding #%d from '%s': %s", idx, provider, exc)

    return SemanticAuditOutput(findings=valid_drafts)


def _compute_retry_delay(
    response: httpx.Response,
    attempt: int,
    base_seconds: float,
) -> float:
    """Honor numeric Retry-After header when present, else use exponential backoff (5s, 10s, 20s)."""
    retry_after = (response.headers.get("retry-after") or "").strip()
    if retry_after:
        try:
            parsed = float(retry_after)
            if parsed > 0:
                return min(parsed, DEFAULT_RETRY_MAX_SECONDS)
        except ValueError:
            pass
    return min(base_seconds * (2**attempt), DEFAULT_RETRY_MAX_SECONDS)


class BaseLLMAuditorClient(ABC):
    """Unified multi-provider interface for structured semantic security audits."""

    provider: str

    def __init__(
        self,
        api_key: str,
        model: str,
        *,
        http_client: httpx.AsyncClient | None = None,
        timeout_seconds: float = 45.0,
        max_batch_chars: int = DEFAULT_MAX_BATCH_CHARS,
        max_batches: int = DEFAULT_MAX_BATCHES,
        max_429_retries: int = DEFAULT_MAX_429_RETRIES,
        retry_base_seconds: float = DEFAULT_RETRY_BASE_SECONDS,
        inter_batch_delay_seconds: float = DEFAULT_INTER_BATCH_DELAY_SECONDS,
    ) -> None:
        self.api_key = api_key
        self.model = model
        self._http_client = http_client
        self.timeout_seconds = timeout_seconds
        self.max_batch_chars = max_batch_chars
        self.max_batches = max_batches
        self.max_429_retries = max_429_retries
        self.retry_base_seconds = retry_base_seconds
        self.inter_batch_delay_seconds = inter_batch_delay_seconds

    @abstractmethod
    async def _invoke_structured(
        self,
        client: httpx.AsyncClient,
        user_prompt: str,
    ) -> dict[str, Any]:
        """Execute a provider-native structured JSON completion call for security auditing."""

    @abstractmethod
    async def _invoke_json_object(
        self,
        client: httpx.AsyncClient,
        system_prompt: str,
        user_prompt: str,
        *,
        tool_name: str,
        json_schema: dict[str, Any],
    ) -> dict[str, Any]:
        """Execute a provider-native JSON completion call with a custom system prompt and schema."""

    async def invoke_json_with_retry(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        tool_name: str,
        json_schema: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Run a single structured JSON completion reusing 429 retry/backoff and graceful error handling."""
        owns_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(
            timeout=httpx.Timeout(connect=10.0, read=self.timeout_seconds, write=10.0, pool=10.0)
        )
        try:
            for attempt in range(self.max_429_retries + 1):
                try:
                    raw = await self._invoke_json_object(
                        client,
                        system_prompt,
                        user_prompt,
                        tool_name=tool_name,
                        json_schema=json_schema,
                    )
                    return raw if isinstance(raw, dict) else None
                except httpx.HTTPStatusError as exc:
                    if exc.response.status_code == 429 and attempt < self.max_429_retries:
                        delay = _compute_retry_delay(exc.response, attempt, self.retry_base_seconds)
                        logger.warning(
                            "LLM provider '%s' (%s) hit 429 (attempt %d/%d); retrying in %.1fs.",
                            self.provider,
                            tool_name,
                            attempt + 1,
                            self.max_429_retries,
                            delay,
                        )
                        await asyncio.sleep(delay)
                        continue
                    logger.warning("LLM provider '%s' (%s) failed: %s", self.provider, tool_name, exc)
                    return None
                except (httpx.HTTPError, ValueError) as exc:
                    logger.warning("LLM provider '%s' (%s) failed: %s", self.provider, tool_name, exc)
                    return None
            return None
        finally:
            if owns_client:
                await client.aclose()

    async def _invoke_batch_with_retry(
        self,
        client: httpx.AsyncClient,
        user_prompt: str,
        batch_idx: int,
        total_batches: int,
    ) -> SemanticAuditOutput | None:
        for attempt in range(self.max_429_retries + 1):
            try:
                raw_json = await self._invoke_structured(client, user_prompt)
                return parse_sanitized_audit_output(raw_json, self.provider)
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code == 429 and attempt < self.max_429_retries:
                    delay = _compute_retry_delay(exc.response, attempt, self.retry_base_seconds)
                    logger.warning(
                        "LLM provider '%s' batch %d/%d hit 429 (attempt %d/%d); retrying in %.1fs.",
                        self.provider,
                        batch_idx,
                        total_batches,
                        attempt + 1,
                        self.max_429_retries,
                        delay,
                    )
                    await asyncio.sleep(delay)
                    continue
                logger.warning(
                    "LLM provider '%s' batch %d/%d failed; continuing with remaining batches: %s",
                    self.provider,
                    batch_idx,
                    total_batches,
                    exc,
                )
                return None
            except (httpx.HTTPError, ValidationError, ValueError) as exc:
                logger.warning(
                    "LLM provider '%s' batch %d/%d failed; continuing with remaining batches: %s",
                    self.provider,
                    batch_idx,
                    total_batches,
                    exc,
                )
                return None
        return None

    async def audit_slices(self, slices: list[ContextSlice]) -> list[Finding]:
        if not slices:
            return []

        batches = batch_context_slices(
            slices,
            max_batch_chars=self.max_batch_chars,
            max_batches=self.max_batches,
        )
        owns_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(
            timeout=httpx.Timeout(connect=10.0, read=self.timeout_seconds, write=10.0, pool=10.0)
        )

        collected: list[Finding] = []
        try:
            for batch_idx, batch in enumerate(batches, start=1):
                if batch_idx > 1 and self.inter_batch_delay_seconds > 0:
                    await asyncio.sleep(self.inter_batch_delay_seconds)

                user_prompt = build_user_prompt(batch)
                valid_paths = {s.rel_path for s in batch}
                parsed = await self._invoke_batch_with_retry(
                    client,
                    user_prompt,
                    batch_idx,
                    len(batches),
                )
                if parsed is not None:
                    collected.extend(_normalize_drafts_to_findings(parsed.findings, valid_paths))
        finally:
            if owns_client:
                await client.aclose()

        return _deduplicate_batch_findings(collected)


class AnthropicAuditorClient(BaseLLMAuditorClient):
    provider = "anthropic"

    async def _invoke_json_object(
        self,
        client: httpx.AsyncClient,
        system_prompt: str,
        user_prompt: str,
        *,
        tool_name: str,
        json_schema: dict[str, Any],
    ) -> dict[str, Any]:
        payload = {
            "model": self.model,
            "max_tokens": 2048,
            "temperature": 0,
            "system": system_prompt,
            "tools": [
                {
                    "name": tool_name,
                    "description": "Return structured JSON matching the requested schema.",
                    "input_schema": json_schema,
                }
            ],
            "tool_choice": {"type": "tool", "name": tool_name},
            "messages": [{"role": "user", "content": user_prompt}],
        }
        resp = await client.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json=payload,
        )
        resp.raise_for_status()
        data = resp.json()
        for block in data.get("content", []):
            if isinstance(block, dict) and block.get("type") == "tool_use" and isinstance(block.get("input"), dict):
                return block["input"]
        return {}

    async def _invoke_structured(
        self,
        client: httpx.AsyncClient,
        user_prompt: str,
    ) -> dict[str, Any]:
        result = await self._invoke_json_object(
            client,
            SYSTEM_PROMPT,
            user_prompt,
            tool_name="submit_security_findings",
            json_schema=_openai_strict_schema(),
        )
        return result if result else {"findings": []}


class OpenAIAuditorClient(BaseLLMAuditorClient):
    provider = "openai"

    def __init__(
        self,
        api_key: str,
        model: str,
        *,
        base_url: str | None = None,
        provider_name: str = "openai",
        http_client: httpx.AsyncClient | None = None,
        timeout_seconds: float = 45.0,
        max_batch_chars: int | None = None,
    ) -> None:
        default_url = DEFAULT_GROQ_BASE_URL if provider_name == "groq" else DEFAULT_OPENAI_BASE_URL
        resolved_base_url = (base_url or "").strip().rstrip("/") or default_url
        is_groq = provider_name == "groq" or "api.groq.com" in resolved_base_url.lower()
        effective_batch_chars = max_batch_chars or (GROQ_MAX_BATCH_CHARS if is_groq else DEFAULT_MAX_BATCH_CHARS)
        super().__init__(
            api_key,
            model,
            http_client=http_client,
            timeout_seconds=timeout_seconds,
            max_batch_chars=effective_batch_chars,
        )
        self.provider = provider_name
        self.base_url = resolved_base_url

    def _use_json_object_mode(self) -> bool:
        # Groq models support json_object universally, whereas strict json_schema varies by model.
        return self.provider == "groq" or "api.groq.com" in self.base_url.lower()

    async def _invoke_json_object(
        self,
        client: httpx.AsyncClient,
        system_prompt: str,
        user_prompt: str,
        *,
        tool_name: str,
        json_schema: dict[str, Any],
    ) -> dict[str, Any]:
        if self._use_json_object_mode():
            response_format: dict[str, Any] = {"type": "json_object"}
        else:
            response_format = {
                "type": "json_schema",
                "json_schema": {
                    "name": tool_name,
                    "strict": True,
                    "schema": json_schema,
                },
            }

        payload = {
            "model": self.model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "response_format": response_format,
        }
        resp = await client.post(
            f"{self.base_url}/chat/completions",
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            json=payload,
        )
        resp.raise_for_status()
        data = resp.json()
        content = data["choices"][0]["message"]["content"]
        return json.loads(content) if isinstance(content, str) else {}

    async def _invoke_structured(
        self,
        client: httpx.AsyncClient,
        user_prompt: str,
    ) -> dict[str, Any]:
        schema = _openai_strict_schema()
        if self._use_json_object_mode():
            # Use a concrete JSON object example rather than raw JSON Schema metadata so models
            # never accidentally echo schema "required" key lists into the findings array.
            system_content = (
                f"{SYSTEM_PROMPT}\n\n"
                'Return ONLY a JSON object with a single top-level key "findings" containing an array '
                'of finding objects (or {"findings": []} if none). Every object MUST follow this exact shape:\n'
                f"{_GROQ_JSON_OBJECT_EXAMPLE}"
            )
        else:
            system_content = SYSTEM_PROMPT

        result = await self._invoke_json_object(
            client,
            system_content,
            user_prompt,
            tool_name="vibeguard_semantic_audit",
            json_schema=schema,
        )
        return result if result else {"findings": []}


class GeminiAuditorClient(BaseLLMAuditorClient):
    provider = "gemini"

    async def _invoke_json_object(
        self,
        client: httpx.AsyncClient,
        system_prompt: str,
        user_prompt: str,
        *,
        tool_name: str,
        json_schema: dict[str, Any],
    ) -> dict[str, Any]:
        _ = (tool_name, json_schema)
        payload = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0,
                "responseMimeType": "application/json",
            },
        }
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent"
        resp = await client.post(
            url,
            headers={
                "x-goog-api-key": self.api_key,
                "Content-Type": "application/json",
            },
            json=payload,
        )
        resp.raise_for_status()
        data = resp.json()
        candidates = data.get("candidates", [])
        if not candidates:
            return {}
        parts = candidates[0].get("content", {}).get("parts", [])
        text = "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))
        return json.loads(text) if text.strip() else {}

    async def _invoke_structured(
        self,
        client: httpx.AsyncClient,
        user_prompt: str,
    ) -> dict[str, Any]:
        payload = {
            "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0,
                "responseMimeType": "application/json",
                "responseSchema": _gemini_response_schema(),
            },
        }
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent"
        resp = await client.post(
            url,
            headers={
                "x-goog-api-key": self.api_key,
                "Content-Type": "application/json",
            },
            json=payload,
        )
        resp.raise_for_status()
        data = resp.json()
        candidates = data.get("candidates", [])
        if not candidates:
            return {"findings": []}
        parts = candidates[0].get("content", {}).get("parts", [])
        text = "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))
        return json.loads(text) if text.strip() else {"findings": []}


def is_api_key_configured(api_key: str | None) -> bool:
    if not api_key:
        return False
    return api_key.strip().lower() not in _PLACEHOLDER_KEYS


def create_auditor_client(
    provider: str,
    api_key: str,
    *,
    model: str | None = None,
    base_url: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> BaseLLMAuditorClient:
    """Instantiate the configured multi-provider LLM auditor client."""
    normalized = provider.strip().lower()
    resolved_model = (model or "").strip() or DEFAULT_MODELS.get(normalized, "")

    if normalized == "anthropic":
        return AnthropicAuditorClient(api_key, resolved_model, http_client=http_client)
    if normalized == "openai":
        return OpenAIAuditorClient(
            api_key,
            resolved_model,
            base_url=base_url,
            provider_name="openai",
            http_client=http_client,
        )
    if normalized == "groq":
        return OpenAIAuditorClient(
            api_key,
            resolved_model,
            base_url=base_url or DEFAULT_GROQ_BASE_URL,
            provider_name="groq",
            http_client=http_client,
        )
    if normalized == "gemini":
        return GeminiAuditorClient(api_key, resolved_model, http_client=http_client)

    raise ValueError(
        f"Unsupported LLM_PROVIDER '{provider}'. Expected 'anthropic', 'openai', 'groq', or 'gemini'."
    )
