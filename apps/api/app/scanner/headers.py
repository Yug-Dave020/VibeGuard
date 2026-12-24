"""HTTP Security Posture Audit: HSTS, CSP, X-Frame-Options, CORS wildcards, and cookie flags."""

from __future__ import annotations

import re
from urllib.parse import urlparse

import httpx

from shared.schemas.finding import Finding, LineRange, Severity

_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
_MIN_HSTS_MAX_AGE = 15_552_000  # 180 days minimum recommended baseline


def _header_finding(
    *,
    title: str,
    severity: Severity,
    cwe: str,
    target_url: str,
    evidence: str,
    remediation: str,
    fix_prompt: str,
) -> Finding:
    return Finding(
        title=title,
        category="http_posture",
        cwe=cwe,
        severity=severity,
        source_file=target_url,
        line_range=LineRange(start=1, end=1),
        evidence=evidence,
        remediation_strategy=remediation,
        fix_prompt=fix_prompt,
    )


def _audit_hsts(target_url: str, headers: httpx.Headers) -> list[Finding]:
    parsed = urlparse(target_url)
    hsts = headers.get("strict-transport-security")

    if parsed.scheme != "https":
        return [
            _header_finding(
                title="Plaintext HTTP Target",
                severity=Severity.HIGH,
                cwe="CWE-319",
                target_url=target_url,
                evidence=f"Target served over plaintext HTTP ({target_url}) without HTTPS redirect.",
                remediation="Enforce HTTPS for all traffic with a 301 redirect and enable HSTS.",
                fix_prompt=(
                    "Configure automatic HTTP-to-HTTPS redirection and set "
                    "'Strict-Transport-Security: max-age=31536000; includeSubDomains' on all responses."
                ),
            )
        ]

    if not hsts:
        return [
            _header_finding(
                title="Missing HSTS Policy",
                severity=Severity.MEDIUM,
                cwe="CWE-319",
                target_url=target_url,
                evidence="Missing Strict-Transport-Security (HSTS) response header on HTTPS origin.",
                remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
                fix_prompt=(
                    "Add the Strict-Transport-Security header ('max-age=31536000; includeSubDomains') "
                    "in your Next.js headers() config or reverse proxy middleware."
                ),
            )
        ]

    match = _MAX_AGE_RE.search(hsts)
    max_age = int(match.group(1)) if match else 0
    if max_age < _MIN_HSTS_MAX_AGE:
        return [
            _header_finding(
                title="Weak HSTS Policy",
                severity=Severity.LOW,
                cwe="CWE-319",
                target_url=target_url,
                evidence=f"Weak HSTS header: '{hsts}' (max-age={max_age}s < {_MIN_HSTS_MAX_AGE}s).",
                remediation="Increase HSTS max-age to at least 31536000 seconds (1 year).",
                fix_prompt="Update Strict-Transport-Security to 'max-age=31536000; includeSubDomains'.",
            )
        ]

    return []


def _audit_csp(target_url: str, headers: httpx.Headers) -> list[Finding]:
    csp = headers.get("content-security-policy")
    if not csp:
        return [
            _header_finding(
                title="Missing Content-Security-Policy",
                severity=Severity.MEDIUM,
                cwe="CWE-693",
                target_url=target_url,
                evidence="Missing Content-Security-Policy (CSP) response header.",
                remediation=(
                    "Define a restrictive Content-Security-Policy limiting script-src, object-src, "
                    "and frame-ancestors to trusted origins."
                ),
                fix_prompt=(
                    "Add a Content-Security-Policy header via middleware or next.config headers() "
                    "using nonces or strict allowlists for script-src, style-src, connect-src, and frame-ancestors 'none'."
                ),
            )
        ]

    lower = csp.lower()
    weaknesses: list[str] = []
    if "'unsafe-eval'" in lower:
        weaknesses.append("'unsafe-eval'")
    if "'unsafe-inline'" in lower and "script-src" in lower:
        weaknesses.append("'unsafe-inline' in script-src")

    if weaknesses:
        return [
            _header_finding(
                title="Permissive Content-Security-Policy",
                severity=Severity.LOW,
                cwe="CWE-693",
                target_url=target_url,
                evidence=f"Permissive Content-Security-Policy allows {', '.join(weaknesses)}: {csp[:240]}",
                remediation="Replace unsafe CSP directives with per-request cryptographic nonces or strict hashes.",
                fix_prompt=(
                    "Tighten the Content-Security-Policy by removing 'unsafe-eval'/'unsafe-inline' "
                    "from script-src and adopting per-request nonces in middleware."
                ),
            )
        ]

    return []


def _audit_clickjacking(target_url: str, headers: httpx.Headers) -> list[Finding]:
    xfo = headers.get("x-frame-options")
    csp = (headers.get("content-security-policy") or "").lower()
    if xfo or "frame-ancestors" in csp:
        return []

    return [
        _header_finding(
            title="Missing Clickjacking Protection",
            severity=Severity.MEDIUM,
            cwe="CWE-1021",
            target_url=target_url,
            evidence="Neither X-Frame-Options nor CSP frame-ancestors is set (clickjacking risk).",
            remediation="Set 'X-Frame-Options: DENY' (or SAMEORIGIN) and CSP 'frame-ancestors \"none\"'.",
            fix_prompt=(
                "Configure 'X-Frame-Options: DENY' and CSP 'frame-ancestors 'none'' in your web framework "
                "or edge proxy response headers."
            ),
        )
    ]


def _audit_cors(target_url: str, headers: httpx.Headers) -> list[Finding]:
    acao = (headers.get("access-control-allow-origin") or "").strip()
    acac = (headers.get("access-control-allow-credentials") or "").strip().lower()
    if not acao:
        return []

    if acao == "*":
        severity = Severity.HIGH if acac == "true" else Severity.MEDIUM
        return [
            _header_finding(
                title="Wildcard CORS Origin",
                severity=severity,
                cwe="CWE-942",
                target_url=target_url,
                evidence=(
                    "Overly permissive CORS header: Access-Control-Allow-Origin: *"
                    + (" with Access-Control-Allow-Credentials: true" if acac == "true" else "")
                ),
                remediation=(
                    "Replace wildcard CORS with an explicit allowlist of trusted frontend origins "
                    "and avoid allowing credentials on untrusted origins."
                ),
                fix_prompt=(
                    "Restrict CORS middleware so Access-Control-Allow-Origin only matches your explicit "
                    "production domain allowlist instead of '*'."
                ),
            )
        ]

    # Reflection of an arbitrary probe origin with credentials allows cross-origin session theft.
    if acao == "https://vibeguard-cors-probe.invalid" and acac == "true":
        return [
            _header_finding(
                title="CORS Origin Reflection",
                severity=Severity.HIGH,
                cwe="CWE-942",
                target_url=target_url,
                evidence=(
                    "Arbitrary Origin reflection with credentials enabled: "
                    f"Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: true"
                ),
                remediation="Validate incoming Origin headers against a strict static allowlist before echoing them.",
                fix_prompt=(
                    "Stop dynamically echoing request Origin headers in CORS responses; validate Origin "
                    "against a hardcoded list of trusted origins."
                ),
            )
        ]

    return []


def _audit_cookies(target_url: str, headers: httpx.Headers) -> list[Finding]:
    findings: list[Finding] = []
    raw_cookies = headers.get_list("set-cookie")
    is_https = urlparse(target_url).scheme == "https"

    for raw_cookie in raw_cookies:
        parts = [part.strip() for part in raw_cookie.split(";") if part.strip()]
        if not parts:
            continue
        cookie_name = parts[0].split("=", 1)[0].strip() or "unnamed"
        attrs_lower = {part.lower().split("=", 1)[0]: part for part in parts[1:]}

        missing_flags: list[str] = []
        if "httponly" not in attrs_lower:
            missing_flags.append("HttpOnly")
        if is_https and "secure" not in attrs_lower:
            missing_flags.append("Secure")
        if "samesite" not in attrs_lower:
            missing_flags.append("SameSite")

        if not missing_flags:
            continue

        is_sensitive_name = any(
            token in cookie_name.lower() for token in ("session", "auth", "token", "sid", "jwt", "csrf")
        )
        severity = Severity.HIGH if (is_sensitive_name and "HttpOnly" in missing_flags) else Severity.MEDIUM
        findings.append(
            _header_finding(
                title=f"Insecure Cookie Flags: {cookie_name}",
                severity=severity,
                cwe="CWE-614" if "Secure" in missing_flags else "CWE-1004",
                target_url=target_url,
                evidence=f"Cookie '{cookie_name}' is missing security flags: {', '.join(missing_flags)}.",
                remediation=(
                    f"Set {', '.join(missing_flags)} on cookie '{cookie_name}' "
                    "(e.g., HttpOnly; Secure; SameSite=Lax)."
                ),
                fix_prompt=(
                    f"Update the Set-Cookie options for '{cookie_name}' to include "
                    "httpOnly: true, secure: true, and sameSite: 'lax' (or 'strict')."
                ),
            )
        )

    return findings


def audit_http_posture(target_url: str, headers: httpx.Headers) -> list[Finding]:
    """Run all HTTP header, CORS, and cookie posture checks against a response."""
    findings: list[Finding] = []
    findings.extend(_audit_hsts(target_url, headers))
    findings.extend(_audit_csp(target_url, headers))
    findings.extend(_audit_clickjacking(target_url, headers))
    findings.extend(_audit_cors(target_url, headers))
    findings.extend(_audit_cookies(target_url, headers))
    return findings
