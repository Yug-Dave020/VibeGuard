"""Regex and Shannon-entropy secret detection for client JS bundles and source files."""

from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter
from dataclasses import dataclass

from scanner_static.filters import is_test_fixture_path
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
        name="Hardcoded Stripe Live Key",
        regex=re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,99}\b"),
        severity=Severity.CRITICAL,
        cwe="CWE-798",
        min_entropy=3.4,
        remediation=(
            "Immediately revoke and roll the exposed Stripe live secret key in the Stripe Dashboard, "
            "remove it from source/client code, and proxy all Stripe API calls through server-side routes."
        ),
        fix_prompt=(
            "Remove the hardcoded Stripe live key from code, move Stripe SDK calls into "
            "server-only API routes reading process.env.STRIPE_SECRET_KEY, and confirm NEXT_PUBLIC_ "
            "is never used for secret keys."
        ),
    ),
    SecretPattern(
        name="Hardcoded OpenAI API Key",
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
            "process.env.OPENAI_API_KEY so the secret is never committed or bundled into JavaScript."
        ),
    ),
    SecretPattern(
        name="Hardcoded AWS Access Key",
        regex=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        severity=Severity.CRITICAL,
        cwe="CWE-798",
        min_entropy=3.2,
        remediation=(
            "Deactivate and rotate the exposed AWS IAM access key immediately and migrate workloads "
            "to short-lived IAM roles or environment-injected credentials."
        ),
        fix_prompt=(
            "Remove the hardcoded AWS access key from source code, load AWS credentials via IAM roles "
            "or server environment variables, and rotate the exposed IAM key."
        ),
    ),
    SecretPattern(
        name="Hardcoded GitHub Access Token",
        regex=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
        severity=Severity.CRITICAL,
        cwe="CWE-798",
        min_entropy=3.6,
        remediation=(
            "Revoke the GitHub personal/app token immediately in GitHub Developer Settings "
            "and inject a scoped replacement via encrypted secrets."
        ),
        fix_prompt=(
            "Remove the hardcoded GitHub token from source code, read it from process.env.GITHUB_TOKEN "
            "on the server only, and revoke the leaked token."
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

# Require balanced quotes, token-safe characters (no spaces/code syntax), and >= 16 chars
# so empty quotes, env lookups, and string-parsing expressions like startsWith('KEY=') never match.
_GENERIC_SECRET_ASSIGN_REGEX = re.compile(
    r"""(?i)(?<!["'])\b(?P<var>[a-z0-9_]*(?:service_?role_?key|service_?key|private_?key|api_?secret|secret_?key|jwt_?secret|signing_?key|access_?token|auth_?token))\b\s*[:=]\s*(?P<q>["'])(?P<val>[A-Za-z0-9+/=._~:-]{16,})(?P=q)"""
)

# Only flag URLs if they embed literal user:password@ credentials.
_CREDENTIAL_URL_REGEX = re.compile(
    r"""\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://([^/\s:@"'`]{1,64}):([^/\s:@"'`]{6,128})@([A-Za-z0-9.-]+(?::\d+)?)"""
)

_URL_VAR_SUFFIX_RE = re.compile(r"(?:url|uri|endpoint|host|origin)$", re.IGNORECASE)
_ENV_LOOKUP_SNIPPETS = ("process.env", "os.getenv", "os.environ", "import.meta.env")
_PLACEHOLDER_PATTERNS = (
    re.compile(r"(?i)^(?:your[_-]|my[_-]|test[_-]|fake[_-]|dummy[_-]|sample[_-])"),
    re.compile(r"(?i)(?:placeholder|example|changeme|replace[_-]?me|insert[_-]?here|todo)"),
    re.compile(r"^<[^>]+>$"),
    re.compile(r"^\*{3,}$"),
    re.compile(r"^(.)\1{7,}$"),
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


def _is_empty_or_placeholder(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    lower = stripped.lower()
    if any(snippet in lower for snippet in _ENV_LOOKUP_SNIPPETS):
        return True
    return any(pattern.search(stripped) for pattern in _PLACEHOLDER_PATTERNS)


def scan_text_for_secrets(
    content: str,
    source_file: str,
    *,
    include_tests: bool = False,
) -> list[Finding]:
    """Scan a JS bundle or source file for exposed secrets via regex and Shannon entropy."""
    if not include_tests and is_test_fixture_path(source_file):
        return []
    findings: list[Finding] = []
    seen_matches: set[tuple[str, str]] = set()

    for pattern in SECRET_PATTERNS:
        for match in pattern.regex.finditer(content):
            token = match.group(0)
            if _is_empty_or_placeholder(token):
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
                    title=pattern.name,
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
            label = "Hardcoded JWT Token"
            severity = Severity.HIGH
            remediation = (
                "Remove hardcoded JWT credentials from source or client bundles. Issue short-lived tokens "
                "dynamically via an authenticated backend session."
            )
            fix_prompt = (
                "Remove the hardcoded JWT from source code and fetch user-scoped tokens dynamically "
                "from your authentication endpoint after verifying user credentials."
            )

        dedup_key = (label, token)
        if dedup_key in seen_matches:
            continue
        seen_matches.add(dedup_key)

        line_no = _line_number_at(content, match.start())
        findings.append(
            Finding(
                title=label,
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

    for match in _CREDENTIAL_URL_REGEX.finditer(content):
        username, password, host = match.group(1), match.group(2), match.group(3)
        if _is_empty_or_placeholder(password) or host.lower() in {"localhost", "127.0.0.1", "example.com"}:
            continue
        if shannon_entropy(password) < 3.0:
            continue
        dedup_key = ("URL with Embedded Credentials", f"{username}@{host}")
        if dedup_key in seen_matches:
            continue
        seen_matches.add(dedup_key)
        line_no = _line_number_at(content, match.start())
        findings.append(
            Finding(
                title="URL with Embedded Credentials",
                category="secret_exposure",
                cwe="CWE-798",
                severity=Severity.HIGH,
                source_file=source_file,
                line_range=LineRange(start=line_no, end=line_no),
                evidence=f"Detected URL with Embedded Credentials for host '{host}' ({username}:{redact_secret(password)}).",
                remediation_strategy=(
                    "Remove embedded credentials from URLs in source code and load connection strings "
                    "from environment variables."
                ),
                fix_prompt=(
                    f"Move the credentialed connection URL for {host} out of {source_file} into a "
                    "server environment variable and rotate the exposed password."
                ),
            )
        )

    for match in _GENERIC_SECRET_ASSIGN_REGEX.finditer(content):
        var_name = match.group("var")
        secret_val = match.group("val").strip()
        if _URL_VAR_SUFFIX_RE.search(var_name):
            continue
        if _is_empty_or_placeholder(secret_val):
            continue
        # Skip values already matched by a higher-confidence provider rule or JWT check.
        if any(secret_val in tok or tok in secret_val for _, tok in seen_matches):
            continue
        entropy = shannon_entropy(secret_val)
        min_entropy = 3.8 if len(secret_val) >= 20 else 4.0
        if entropy < min_entropy:
            continue

        dedup_key = ("High-Entropy Secret Assigned", secret_val)
        if dedup_key in seen_matches:
            continue
        seen_matches.add(dedup_key)
        line_no = _line_number_at(content, match.start())
        findings.append(
            Finding(
                title="High-Entropy Secret Assigned",
                category="secret_exposure",
                cwe="CWE-798",
                severity=Severity.HIGH,
                source_file=source_file,
                line_range=LineRange(start=line_no, end=line_no),
                evidence=(
                    f"Detected High-Entropy Secret Assigned to '{var_name}': {redact_secret(secret_val)} "
                    f"(Shannon entropy: {entropy:.2f} bits/char)"
                ),
                remediation_strategy=(
                    f"Rotate the credential assigned to '{var_name}' and relocate it to a server-side "
                    "environment variable excluded from source control and client bundles."
                ),
                fix_prompt=(
                    f"Replace the hardcoded secret in '{var_name}' ({source_file} line {line_no}) with "
                    "a server-only environment variable lookup and rotate the exposed key."
                ),
            )
        )

    return findings
