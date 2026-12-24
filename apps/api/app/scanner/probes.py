"""Read-only passive exposure probes with soft-404 HTML filtering."""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse
from uuid import uuid4

import httpx
from security.ssrf import (
    DNSResolver,
    SafeHTTPResponse,
    SSRFBlockedError,
    default_dns_resolver,
    ssrf_safe_get,
)

from shared.schemas.finding import Finding, LineRange, Severity

_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,63})\s*=\s*(.+)$", re.MULTILINE)
_HTML_MARKER_RE = re.compile(r"<!doctype\s+html|<html[\s>]", re.IGNORECASE)
_SWAGGER_UI_MARKER_RE = re.compile(r"(?:swagger-ui|SwaggerUIBundle|redoc|openapi\.json)", re.IGNORECASE)


@dataclass(frozen=True)
class Soft404Baseline:
    status_code: int
    content_length: int
    is_html: bool
    title_snippet: str


def _looks_like_html(resp: SafeHTTPResponse) -> bool:
    ctype = (resp.headers.get("content-type") or "").lower()
    if "text/html" in ctype or "application/xhtml" in ctype:
        return True
    return bool(_HTML_MARKER_RE.search(resp.text[:512]))


def _extract_title(text: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", text[:4096], re.IGNORECASE | re.DOTALL)
    return match.group(1).strip().lower() if match else ""


def _matches_soft_404(resp: SafeHTTPResponse, baseline: Soft404Baseline | None) -> bool:
    if baseline is None or baseline.status_code != 200:
        return False
    if _looks_like_html(resp) and baseline.is_html:
        if baseline.title_snippet and _extract_title(resp.text) == baseline.title_snippet:
            return True
        if abs(len(resp.content) - baseline.content_length) <= max(128, int(baseline.content_length * 0.05)):
            return True
    return False


async def _fetch_soft_404_baseline(
    client: httpx.AsyncClient,
    origin: str,
    resolver: DNSResolver,
) -> Soft404Baseline | None:
    """Request a guaranteed-nonexistent route to fingerprint SPA/custom 200 soft-404 pages."""
    canary_url = urljoin(origin, f"/__vibeguard_404_probe_{uuid4().hex[:12]}")
    try:
        resp = await ssrf_safe_get(client, canary_url, max_bytes=64_000, resolver=resolver)
    except (SSRFBlockedError, httpx.HTTPError):
        return None
    return Soft404Baseline(
        status_code=resp.status_code,
        content_length=len(resp.content),
        is_html=_looks_like_html(resp),
        title_snippet=_extract_title(resp.text),
    )


def _check_env_exposure(probe_url: str, resp: SafeHTTPResponse) -> Finding | None:
    if resp.status_code != 200 or _looks_like_html(resp):
        return None
    matches = _ENV_LINE_RE.findall(resp.text[:32_000])
    if len(matches) < 2:
        return None
    exposed_keys = [key for key, _ in matches[:6]]
    return Finding(
        title="Exposed File: /.env",
        category="exposed_endpoint",
        cwe="CWE-200",
        severity=Severity.CRITICAL,
        source_file=probe_url,
        line_range=LineRange(start=1, end=min(len(matches), 20)),
        evidence=f"Publicly readable /.env file exposing environment keys: {', '.join(exposed_keys)} (values redacted).",
        remediation_strategy=(
            "Immediately block public access to dotfiles (.env*) in your web server or deployment config, "
            "remove .env from static/public build directories, and rotate every secret contained in the file."
        ),
        fix_prompt=(
            "Remove .env from publicly served paths, configure your reverse proxy/hosting platform to deny "
            "all requests matching '/.', and rotate all exposed credentials."
        ),
    )


def _check_git_config_exposure(probe_url: str, resp: SafeHTTPResponse) -> Finding | None:
    if resp.status_code != 200 or _looks_like_html(resp):
        return None
    body = resp.text[:32_000]
    if "[core]" not in body or ("repositoryformatversion" not in body and "[remote " not in body):
        return None
    return Finding(
        title="Exposed File: /.git/config",
        category="exposed_endpoint",
        cwe="CWE-538",
        severity=Severity.CRITICAL,
        source_file=probe_url,
        line_range=LineRange(start=1, end=10),
        evidence="Publicly readable /.git/config containing Git repository metadata ([core] / repositoryformatversion).",
        remediation_strategy=(
            "Deny HTTP access to /.git/* at the web server or CDN layer and ensure .git directories "
            "are never copied into production container or static hosting artifacts."
        ),
        fix_prompt=(
            "Add .git to .dockerignore / deployment ignore files and configure your web server to return "
            "404/403 for any request path starting with '/.git'."
        ),
    )


def _check_swagger_json_exposure(probe_url: str, resp: SafeHTTPResponse) -> Finding | None:
    if resp.status_code != 200 or _looks_like_html(resp):
        return None
    try:
        parsed = json.loads(resp.text)
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    if not (("openapi" in parsed or "swagger" in parsed) and "paths" in parsed):
        return None
    spec_version = str(parsed.get("openapi") or parsed.get("swagger"))
    path_count = len(parsed["paths"]) if isinstance(parsed["paths"], dict) else 0
    return Finding(
        title="Exposed API Schema: /swagger.json",
        category="exposed_endpoint",
        cwe="CWE-200",
        severity=Severity.MEDIUM,
        source_file=probe_url,
        line_range=LineRange(start=1, end=1),
        evidence=f"Public OpenAPI/Swagger schema exposed at /swagger.json (spec={spec_version}, paths={path_count}).",
        remediation_strategy=(
            "Disable public OpenAPI schema endpoints in production or gate them behind authentication/VPN."
        ),
        fix_prompt=(
            "Disable /swagger.json in production environments (e.g., only expose OpenAPI routes when "
            "NODE_ENV !== 'production' or APP_ENV === 'development')."
        ),
    )


def _check_api_docs_exposure(
    probe_url: str,
    resp: SafeHTTPResponse,
    baseline: Soft404Baseline | None,
) -> Finding | None:
    if resp.status_code != 200 or _matches_soft_404(resp, baseline):
        return None

    # Accept either raw OpenAPI JSON or genuine Swagger UI / ReDoc HTML.
    if not _looks_like_html(resp):
        try:
            parsed = json.loads(resp.text)
        except ValueError:
            return None
        if not isinstance(parsed, dict) or ("openapi" not in parsed and "swagger" not in parsed):
            return None
        evidence = "Public OpenAPI specification JSON exposed at /api-docs."
    else:
        if not _SWAGGER_UI_MARKER_RE.search(resp.text[:32_000]):
            return None
        evidence = "Public interactive API documentation (Swagger UI / ReDoc) exposed at /api-docs."

    return Finding(
        title="Exposed API Docs: /api-docs",
        category="exposed_endpoint",
        cwe="CWE-200",
        severity=Severity.MEDIUM,
        source_file=probe_url,
        line_range=LineRange(start=1, end=1),
        evidence=evidence,
        remediation_strategy=(
            "Restrict /api-docs in production behind authentication or disable interactive API docs "
            "outside development/staging environments."
        ),
        fix_prompt=(
            "Gate /api-docs behind authentication or disable Swagger/ReDoc middleware when running "
            "in production."
        ),
    )


async def run_passive_probes(
    client: httpx.AsyncClient,
    target_url: str,
    *,
    resolver: DNSResolver = default_dns_resolver,
) -> list[Finding]:
    """Run read-only GET probes for /.env, /.git/config, /swagger.json, and /api-docs."""
    parsed = urlparse(target_url)
    origin = f"{parsed.scheme}://{parsed.netloc}/"
    baseline = await _fetch_soft_404_baseline(client, origin, resolver)

    probe_paths = ("/.env", "/.git/config", "/swagger.json", "/api-docs")

    async def _probe(path: str) -> tuple[str, SafeHTTPResponse | None]:
        probe_url = urljoin(origin, path)
        try:
            resp = await ssrf_safe_get(client, probe_url, max_bytes=128_000, resolver=resolver)
            return path, resp
        except (SSRFBlockedError, httpx.HTTPError):
            return path, None

    responses = dict(await asyncio.gather(*(_probe(p) for p in probe_paths)))
    findings: list[Finding] = []

    env_resp = responses.get("/.env")
    if env_resp is not None and not _matches_soft_404(env_resp, baseline):
        finding = _check_env_exposure(urljoin(origin, "/.env"), env_resp)
        if finding:
            findings.append(finding)

    git_resp = responses.get("/.git/config")
    if git_resp is not None and not _matches_soft_404(git_resp, baseline):
        finding = _check_git_config_exposure(urljoin(origin, "/.git/config"), git_resp)
        if finding:
            findings.append(finding)

    swagger_resp = responses.get("/swagger.json")
    if swagger_resp is not None and not _matches_soft_404(swagger_resp, baseline):
        finding = _check_swagger_json_exposure(urljoin(origin, "/swagger.json"), swagger_resp)
        if finding:
            findings.append(finding)

    docs_resp = responses.get("/api-docs")
    if docs_resp is not None:
        finding = _check_api_docs_exposure(urljoin(origin, "/api-docs"), docs_resp, baseline)
        if finding:
            findings.append(finding)

    return findings
