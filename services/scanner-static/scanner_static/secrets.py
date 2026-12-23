"""Regex and Shannon-entropy secret detection for client JS bundles and source files."""

from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter
from dataclasses import dataclass

from shared.schemas.finding import Finding, LineRange, Severity


@dataclass(frozen=True)
class SecretPattern:
    name: str
    regex: re.Pattern[str]
    severity: Severity
    cwe: str
    min_entropy: float
    remediation: str
    fix_prompt: str


SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        name="Stripe Live Secret Key",
        regex=re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,99}\b"),
        severity=Severity.CRITICAL,
        cwe="CWE-798",
        min_entropy=3.4,
        remediation=(
            "Immediately revoke and roll the exposed Stripe live secret key in the Stripe Dashboard, "
            "remove it from client-side code, and proxy all Stripe API calls through server-side routes."
        ),
        fix_prompt=(
            "Remove the hardcoded Stripe live key from client-side code, move Stripe SDK calls into "
            "server-only API routes reading process.env.STRIPE_SECRET_KEY, and confirm NEXT_PUBLIC_ "
            "is never used for secret keys."
        ),
    ),
    SecretPattern(
        name="OpenAI API Key",
        regex=re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{24,}\b"),
        severity=Severity.CRITICAL,
        cwe="CWE-798",
        min_entropy=3.6,
        remediation=(
            "Revoke the exposed OpenAI API key immediately, move LLM calls to a server-side endpoint, "
            "and load the replacement key strictly from server environment variables."
        ),
        fix_prompt=(
            "Move all OpenAI API requests out of client components into a backend route handler using "
            "process.env.OPENAI_API_KEY so the secret is never bundled into browser JavaScript."
        ),
    ),
    SecretPattern(
        name="Firebase API Key",
        regex=re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        severity=Severity.MEDIUM,
        cwe="CWE-798",
        min_entropy=3.5,
        remediation=(
            "Restrict this Firebase/Google API key in Google Cloud Console to approved HTTP referrers "
            "and required APIs only, and audit Firestore/RTDB security rules to prevent unauthorized access."
        ),
        fix_prompt=(
            "Verify that Firebase Security Rules enforce authentication and authorization server-side "
            "and restrict this Google API key by HTTP referrer and API scope in Google Cloud Console."
        ),
    ),
)

_JWT_REGEX = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_SUPABASE_ROLE_CONTEXT_REGEX = re.compile(
    r"(?:service_role|SUPABASE_SERVICE_ROLE_KEY|serviceRoleKey)",
    re.IGNORECASE,
)
_GENERIC_SECRET_ASSIGN_REGEX = re.compile(
    r"""(?i)\b(?:supabase_service_role_key|service_role_key|private_key|api_secret|secret_key)\b\s*[:=]\s*["']([A-Za-z0-9+/=._-]{24,})["']"""
)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def redact_secret(secret: str) -> str:
    """Mask the center of a secret so reports never expose full credentials."""
    if len(secret) <= 10:
        return "***REDACTED***"
    return f"{secret[:6]}...{secret[-4:]}"


def _line_number_at(content: str, offset: int) -> int:
    return content.count("\n", 0, offset) + 1


def _decode_jwt_segment(segment: str) -> dict[str, object] | None:
    padding = "=" * (-len(segment) % 4)
    try:
        raw = base64.urlsafe_b64decode(segment + padding)
        parsed = json.loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except (ValueError, UnicodeDecodeError):
        return None


def _is_placeholder_secret(value: str) -> bool:
    lower = value.lower()
    placeholder_tokens = ("example", "placeholder", "your_key", "changeme", "dummy", "test_key")
    return any(token in lower for token in placeholder_tokens)


def scan_text_for_secrets(content: str, source_file: str) -> list[Finding]:
    """Scan a JS bundle or source file for exposed secrets via regex and Shannon entropy."""
    findings: list[Finding] = []
    seen_matches: set[tuple[str, str]] = set()

    for pattern in SECRET_PATTERNS:
        for match in pattern.regex.finditer(content):
            token = match.group(0)
            if _is_placeholder_secret(token):
                continue
            entropy = shannon_entropy(token)
            if entropy < pattern.min_entropy:
                continue
            dedup_key = (pattern.name, token)
            if dedup_key in seen_matches:
                continue
            seen_matches.add(dedup_key)
            line_no = _line_number_at(content, match.start())
            findings.append(
                Finding(
                    category="secret_exposure",
                    cwe=pattern.cwe,
                    severity=pattern.severity,
                    source_file=source_file,
                    line_range=LineRange(start=line_no, end=line_no),
                    evidence=(
                        f"Detected {pattern.name}: {redact_secret(token)} "
                        f"(Shannon entropy: {entropy:.2f} bits/char)"
                    ),
                    remediation_strategy=pattern.remediation,
                    fix_prompt=pattern.fix_prompt,
                )
            )

    for match in _JWT_REGEX.finditer(content):
        token = match.group(0)
        parts = token.split(".")
        header = _decode_jwt_segment(parts[0])
        payload = _decode_jwt_segment(parts[1])
        if not header or not payload or "alg" not in header:
            continue

        sig_entropy = shannon_entropy(parts[2])
        if sig_entropy < 3.6:
            continue

        role = str(payload.get("role", "")).lower()
        issuer = str(payload.get("iss", "")).lower()
        context_slice = content[max(0, match.start() - 120) : min(len(content), match.end() + 120)]

        # Public Supabase anon keys are intentionally embedded in frontend bundles; skip unless privileged.
        if role == "anon" and "supabase" in issuer:
            continue

        is_supabase_service_role = role == "service_role" and (
            "supabase" in issuer or bool(_SUPABASE_ROLE_CONTEXT_REGEX.search(context_slice))
        )

        if is_supabase_service_role:
            label = "Supabase service_role Key"
            severity = Severity.CRITICAL
            remediation = (
                "Immediately rotate the Supabase service_role key in Project Settings > API. "
                "The service_role key bypasses Row Level Security (RLS) and must only run on trusted servers."
            )
            fix_prompt = (
                "Replace the client-side Supabase service_role key with the public anon key on the frontend, "
                "enforce Row Level Security (RLS) policies on all tables, and move admin database queries "
                "to server-side routes using process.env.SUPABASE_SERVICE_ROLE_KEY."
            )
        else:
            label = "Hardcoded JWT"
            severity = Severity.HIGH
            remediation = (
                "Remove hardcoded JWT credentials from client-side bundles. Issue short-lived tokens "
                "dynamically via an authenticated backend session."
            )
            fix_prompt = (
                "Remove the hardcoded JWT from client code and fetch user-scoped tokens dynamically "
                "from your authentication endpoint after verifying user credentials."
            )

        dedup_key = (label, token)
        if dedup_key in seen_matches:
            continue
        seen_matches.add(dedup_key)

        line_no = _line_number_at(content, match.start())
        findings.append(
            Finding(
                category="secret_exposure",
                cwe="CWE-798",
                severity=severity,
                source_file=source_file,
                line_range=LineRange(start=line_no, end=line_no),
                evidence=(
                    f"Detected {label}: {redact_secret(token)} "
                    f"(signature entropy: {sig_entropy:.2f} bits/char)"
                ),
                remediation_strategy=remediation,
                fix_prompt=fix_prompt,
            )
        )

    for match in _GENERIC_SECRET_ASSIGN_REGEX.finditer(content):
        secret_val = match.group(1)
        if _is_placeholder_secret(secret_val):
            continue
        entropy = shannon_entropy(secret_val)
        if entropy < 4.3:
            continue
        dedup_key = ("High-Entropy Secret Assignment", secret_val)
        if dedup_key in seen_matches or any(secret_val in tok for _, tok in seen_matches):
            continue
        seen_matches.add(dedup_key)
        line_no = _line_number_at(content, match.start())
        findings.append(
            Finding(
                category="secret_exposure",
                cwe="CWE-798",
                severity=Severity.HIGH,
                source_file=source_file,
                line_range=LineRange(start=line_no, end=line_no),
                evidence=(
                    f"High-entropy secret assignment detected: {redact_secret(secret_val)} "
                    f"(Shannon entropy: {entropy:.2f} bits/char)"
                ),
                remediation_strategy=(
                    "Rotate the exposed credential and relocate it to server-side environment variables "
                    "excluded from client JavaScript bundles."
                ),
                fix_prompt=(
                    "Move this secret out of client-side code into a server-only environment variable "
                    "and proxy requests requiring it through a backend API endpoint."
                ),
            )
        )

    return findings
