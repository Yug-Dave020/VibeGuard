"""Async npm and PyPI slopsquatting & supply-chain dependency validator."""

from __future__ import annotations

import asyncio
import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal
from urllib.parse import quote

import httpx

from scanner_static.filters import TEST_DIR_NAMES
from scanner_static.semgrep_runner import extract_code_snippet
from shared.schemas.finding import Finding, LineRange, Severity

Ecosystem = Literal["npm", "pypi"]

_SKIP_DIRS: frozenset[str] = frozenset(
    {".git", ".next", "node_modules", "dist", "build", ".venv", "venv", "__pycache__", *TEST_DIR_NAMES}
)

_CORE_NPM_PACKAGES: frozenset[str] = frozenset(
    {
        "react",
        "react-dom",
        "next",
        "express",
        "axios",
        "lodash",
        "tailwindcss",
        "typescript",
        "zod",
        "prisma",
        "stripe",
        "openai",
        "mongoose",
        "jsonwebtoken",
        "bcryptjs",
        "cors",
        "dotenv",
        "framer-motion",
        "lucide-react",
        "eslint",
        "vite",
        "webpack",
        "clsx",
        "zustand",
        "drizzle-orm",
        "pg",
        "redis",
        "ioredis",
        "socket.io",
        "firebase",
        "supabase",
    }
)

_CORE_PYPI_PACKAGES: frozenset[str] = frozenset(
    {
        "fastapi",
        "pydantic",
        "pydantic-settings",
        "uvicorn",
        "starlette",
        "requests",
        "httpx",
        "aiohttp",
        "sqlalchemy",
        "alembic",
        "django",
        "flask",
        "openai",
        "anthropic",
        "stripe",
        "supabase",
        "redis",
        "celery",
        "arq",
        "psycopg",
        "psycopg2",
        "asyncpg",
        "numpy",
        "pandas",
        "scipy",
        "pytest",
        "ruff",
        "cryptography",
        "pyjwt",
        "passlib",
        "python-dotenv",
        "python-multipart",
        "pyyaml",
        "boto3",
        "langchain",
    }
)

_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?")
_ZERO_DAY_WINDOW = timedelta(days=7)
_MAX_DEPS_PER_SCAN = 80


@dataclass(frozen=True)
class DependencySpec:
    ecosystem: Ecosystem
    name: str
    manifest_file: Path
    rel_manifest: str
    line: int


def damerau_levenshtein_distance(a: str, b: str) -> int:
    """Optimal String Alignment distance treating adjacent transpositions (e.g. axois/axios) as edit distance 1."""
    if a == b:
        return 0
    len_a, len_b = len(a), len(b)
    if not len_a:
        return len_b
    if not len_b:
        return len_a

    dp = [[0] * (len_b + 1) for _ in range(len_a + 1)]
    for i in range(len_a + 1):
        dp[i][0] = i
    for j in range(len_b + 1):
        dp[0][j] = j

    for i in range(1, len_a + 1):
        for j in range(1, len_b + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[len_a][len_b]


def find_typosquat_target(name: str, ecosystem: Ecosystem) -> str | None:
    """Return the closest core package if name looks like a typosquat, else None."""
    normalized = name.lower().replace("_", "-")
    if normalized.startswith("@"):
        return None
    corpus = _CORE_NPM_PACKAGES if ecosystem == "npm" else _CORE_PYPI_PACKAGES
    if normalized in corpus:
        return None

    for core in corpus:
        dist = damerau_levenshtein_distance(normalized, core)
        max_dist = 2 if len(core) >= 8 else 1
        if 1 <= dist <= max_dist:
            return core
    return None


def parse_package_json(file_path: Path, repo_root: Path) -> list[DependencySpec]:
    try:
        raw_text = file_path.read_text(encoding="utf-8", errors="replace")
        data = json.loads(raw_text)
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []

    lines = raw_text.splitlines()
    rel = file_path.relative_to(repo_root).as_posix()
    deps: list[DependencySpec] = []
    seen: set[str] = set()

    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for pkg_name, version_spec in block.items():
            if not isinstance(pkg_name, str) or pkg_name in seen:
                continue
            # Skip local workspace/file/git protocol references.
            if isinstance(version_spec, str) and version_spec.startswith(
                ("file:", "workspace:", "link:", "git+", "http://", "https://")
            ):
                continue
            seen.add(pkg_name)
            line_no = _find_json_key_line(lines, pkg_name)
            deps.append(
                DependencySpec(
                    ecosystem="npm",
                    name=pkg_name,
                    manifest_file=file_path,
                    rel_manifest=rel,
                    line=line_no,
                )
            )
    return deps


def _find_json_key_line(lines: list[str], key: str) -> int:
    needle = f'"{key}"'
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return 1


def parse_requirements_txt(file_path: Path, repo_root: Path) -> list[DependencySpec]:
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    rel = file_path.relative_to(repo_root).as_posix()
    deps: list[DependencySpec] = []
    seen: set[str] = set()

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.split("#", 1)[0].strip()
        if not stripped or stripped.startswith(("-", "git+", "http://", "https://", ".", "/")):
            continue
        match = _REQ_NAME_RE.match(stripped)
        if not match:
            continue
        pkg_name = match.group(1)
        normalized = pkg_name.lower().replace("_", "-")
        if normalized in seen:
            continue
        seen.add(normalized)
        deps.append(
            DependencySpec(
                ecosystem="pypi",
                name=pkg_name,
                manifest_file=file_path,
                rel_manifest=rel,
                line=idx,
            )
        )
    return deps


def discover_dependencies(repo_root: Path) -> list[DependencySpec]:
    """Find and parse package.json and requirements*.txt files inside repo_root."""
    deps: list[DependencySpec] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for filename in filenames:
            path = Path(dirpath) / filename
            if path.is_symlink():
                continue
            if filename == "package.json":
                deps.extend(parse_package_json(path, repo_root))
            elif filename == "requirements.txt" or (
                filename.startswith("requirements") and filename.endswith(".txt")
            ):
                deps.extend(parse_requirements_txt(path, repo_root))
    return deps[:_MAX_DEPS_PER_SCAN]


def _parse_iso_datetime(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        normalized = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def _supply_chain_finding(
    dep: DependencySpec,
    *,
    title: str,
    severity: Severity,
    cwe: str,
    message: str,
    remediation: str,
    fix_prompt: str,
) -> Finding:
    snippet = extract_code_snippet(dep.manifest_file, dep.line, dep.line, context_lines=1)
    evidence = f"{message}\n{snippet}" if snippet else message
    return Finding(
        title=title,
        category="supply_chain",
        cwe=cwe,
        severity=severity,
        source_file=dep.rel_manifest,
        line_range=LineRange(start=dep.line, end=dep.line),
        evidence=evidence,
        remediation_strategy=remediation,
        fix_prompt=fix_prompt,
    )


async def _audit_npm_package(
    client: httpx.AsyncClient,
    dep: DependencySpec,
    now: datetime,
) -> list[Finding]:
    findings: list[Finding] = []
    typosquat_of = find_typosquat_target(dep.name, "npm")
    encoded_name = quote(dep.name, safe="@/")
    url = f"https://registry.npmjs.org/{encoded_name}"

    try:
        resp = await client.get(url)
    except httpx.HTTPError:
        return findings

    if resp.status_code == 404:
        hint = f" (resembles core package '{typosquat_of}')" if typosquat_of else ""
        findings.append(
            _supply_chain_finding(
                dep,
                title=f"Hallucinated Package: {dep.name}",
                severity=Severity.HIGH,
                cwe="CWE-1357",
                message=(
                    f"Hallucinated npm package '{dep.name}' does not exist on the public npm registry"
                    f"{hint} — high slopsquatting risk."
                ),
                remediation=(
                    f"Remove '{dep.name}' from {dep.rel_manifest} and replace it with a verified, "
                    "well-maintained package. Attackers actively register LLM-hallucinated names."
                ),
                fix_prompt=(
                    f"Remove the non-existent npm dependency '{dep.name}' from {dep.rel_manifest} "
                    + (
                        f"and replace it with the legitimate '{typosquat_of}' package."
                        if typosquat_of
                        else "and update imports to use a real, vetted npm package."
                    )
                ),
            )
        )
        return findings

    if resp.status_code != 200:
        return findings

    try:
        data = resp.json()
    except ValueError:
        return findings

    if typosquat_of:
        findings.append(
            _supply_chain_finding(
                dep,
                title=f"Typosquatting Risk: {dep.name}",
                severity=Severity.HIGH,
                cwe="CWE-1357",
                message=(
                    f"Potential npm typosquatting package '{dep.name}' closely resembles "
                    f"core package '{typosquat_of}'."
                ),
                remediation=(
                    f"Verify whether '{dep.name}' was intended instead of '{typosquat_of}'. "
                    "Replace with the official package and regenerate your lockfile."
                ),
                fix_prompt=(
                    f"Audit '{dep.name}' in {dep.rel_manifest} line {dep.line}; if unintended, "
                    f"replace it with '{typosquat_of}' and inspect any imports referencing it."
                ),
            )
        )

    time_meta = data.get("time") if isinstance(data.get("time"), dict) else {}
    created_dt = _parse_iso_datetime(time_meta.get("created"))
    if created_dt is not None and (now - created_dt) < _ZERO_DAY_WINDOW:
        age_days = max(0, (now - created_dt).days)
        findings.append(
            _supply_chain_finding(
                dep,
                title=f"Zero-Day Dependency: {dep.name}",
                severity=Severity.HIGH,
                cwe="CWE-829",
                message=(
                    f"Zero-day npm dependency '{dep.name}' was first published {age_days} day(s) ago "
                    f"({created_dt.date().isoformat()}) — elevated supply-chain takeover risk."
                ),
                remediation=(
                    "Avoid newly published (< 7 days) unvetted packages in production builds; "
                    "audit source code and maintainer provenance before adopting."
                ),
                fix_prompt=(
                    f"Review newly published npm dependency '{dep.name}' in {dep.rel_manifest} line {dep.line} "
                    "and replace it with an established alternative or pin and audit its source."
                ),
            )
        )

    maintainers = data.get("maintainers")
    has_maintainers = isinstance(maintainers, list) and len(maintainers) > 0
    has_source_links = bool(data.get("repository") or data.get("homepage"))
    versions = data.get("versions") if isinstance(data.get("versions"), dict) else {}
    if (not has_maintainers) or (not has_source_links and len(versions) <= 2):
        findings.append(
            _supply_chain_finding(
                dep,
                title=f"Unverified Dependency: {dep.name}",
                severity=Severity.MEDIUM,
                cwe="CWE-829",
                message=(
                    f"Unverified npm maintainer/provenance for '{dep.name}' "
                    "(missing maintainer metadata or public source repository link)."
                ),
                remediation=(
                    "Verify the package maintainer and source repository provenance, or switch to a "
                    "widely audited alternative."
                ),
                fix_prompt=(
                    f"Verify maintainer provenance for '{dep.name}' in {dep.rel_manifest} line {dep.line} "
                    "or replace it with a well-maintained package with public source links."
                ),
            )
        )

    return findings


async def _audit_pypi_package(
    client: httpx.AsyncClient,
    dep: DependencySpec,
    now: datetime,
) -> list[Finding]:
    findings: list[Finding] = []
    typosquat_of = find_typosquat_target(dep.name, "pypi")
    encoded_name = quote(dep.name, safe="")
    url = f"https://pypi.org/pypi/{encoded_name}/json"

    try:
        resp = await client.get(url)
    except httpx.HTTPError:
        return findings

    if resp.status_code == 404:
        hint = f" (resembles core package '{typosquat_of}')" if typosquat_of else ""
        findings.append(
            _supply_chain_finding(
                dep,
                title=f"Hallucinated Package: {dep.name}",
                severity=Severity.HIGH,
                cwe="CWE-1357",
                message=(
                    f"Hallucinated PyPI package '{dep.name}' does not exist on PyPI"
                    f"{hint} — high slopsquatting risk."
                ),
                remediation=(
                    f"Remove '{dep.name}' from {dep.rel_manifest} and install only verified packages "
                    "to prevent slopsquatting compromises."
                ),
                fix_prompt=(
                    f"Remove the non-existent PyPI package '{dep.name}' from {dep.rel_manifest} "
                    + (
                        f"and replace it with '{typosquat_of}'."
                        if typosquat_of
                        else "and replace it with a real, vetted Python package."
                    )
                ),
            )
        )
        return findings

    if resp.status_code != 200:
        return findings

    try:
        data = resp.json()
    except ValueError:
        return findings

    if typosquat_of:
        findings.append(
            _supply_chain_finding(
                dep,
                title=f"Typosquatting Risk: {dep.name}",
                severity=Severity.HIGH,
                cwe="CWE-1357",
                message=(
                    f"Potential PyPI typosquatting package '{dep.name}' closely resembles "
                    f"core package '{typosquat_of}'."
                ),
                remediation=(
                    f"Confirm whether '{dep.name}' was a typo for '{typosquat_of}' and replace it "
                    "in your requirements file."
                ),
                fix_prompt=(
                    f"Audit '{dep.name}' in {dep.rel_manifest} line {dep.line}; if unintended, "
                    f"replace it with '{typosquat_of}'."
                ),
            )
        )

    releases = data.get("releases") if isinstance(data.get("releases"), dict) else {}
    upload_times: list[datetime] = []
    for files in releases.values():
        if not isinstance(files, list):
            continue
        for file_meta in files:
            if isinstance(file_meta, dict):
                dt = _parse_iso_datetime(file_meta.get("upload_time_iso_8601"))
                if dt is not None:
                    upload_times.append(dt)

    if upload_times:
        earliest = min(upload_times)
        if (now - earliest) < _ZERO_DAY_WINDOW:
            age_days = max(0, (now - earliest).days)
            findings.append(
                _supply_chain_finding(
                    dep,
                    title=f"Zero-Day Dependency: {dep.name}",
                    severity=Severity.HIGH,
                    cwe="CWE-829",
                    message=(
                        f"Zero-day PyPI dependency '{dep.name}' was first published {age_days} day(s) ago "
                        f"({earliest.date().isoformat()}) — elevated supply-chain risk."
                    ),
                    remediation=(
                        "Avoid adopting unvetted packages published less than 7 days ago without "
                        "auditing the wheel/sdist source and maintainer identity."
                    ),
                    fix_prompt=(
                        f"Audit newly published PyPI package '{dep.name}' in {dep.rel_manifest} line {dep.line} "
                        "or replace it with an established package."
                    ),
                )
            )

    info = data.get("info") if isinstance(data.get("info"), dict) else {}
    has_identity = bool(
        info.get("author")
        or info.get("author_email")
        or info.get("maintainer")
        or info.get("maintainer_email")
    )
    project_urls = info.get("project_urls") if isinstance(info.get("project_urls"), dict) else {}
    has_links = bool(info.get("home_page") or project_urls)
    if not has_identity or (not has_links and len(releases) <= 2):
        findings.append(
            _supply_chain_finding(
                dep,
                title=f"Unverified Dependency: {dep.name}",
                severity=Severity.MEDIUM,
                cwe="CWE-829",
                message=(
                    f"Unverified PyPI maintainer metadata for '{dep.name}' "
                    "(missing author/maintainer identity or project repository URLs)."
                ),
                remediation=(
                    "Verify the package maintainer and source repository before deploying to production."
                ),
                fix_prompt=(
                    f"Check maintainer provenance for '{dep.name}' in {dep.rel_manifest} line {dep.line} "
                    "or replace it with a verified package."
                ),
            )
        )

    return findings


async def validate_repo_dependencies(
    repo_root: Path,
    *,
    http_client: httpx.AsyncClient | None = None,
    now: datetime | None = None,
    concurrency: int = 8,
) -> tuple[list[Finding], int]:
    """Audit package.json and requirements*.txt dependencies against public npm and PyPI registries."""
    deps = discover_dependencies(repo_root)
    if not deps:
        return [], 0

    reference_time = now or datetime.now(UTC)
    semaphore = asyncio.Semaphore(concurrency)
    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(
        timeout=httpx.Timeout(connect=5.0, read=8.0, write=5.0, pool=5.0),
        headers={"User-Agent": "VibeGuard-RegistryAudit/0.1"},
    )

    async def _check(dep: DependencySpec) -> list[Finding]:
        async with semaphore:
            if dep.ecosystem == "npm":
                return await _audit_npm_package(client, dep, reference_time)
            return await _audit_pypi_package(client, dep, reference_time)

    try:
        results = await asyncio.gather(*(_check(d) for d in deps))
    finally:
        if owns_client:
            await client.aclose()

    findings: list[Finding] = []
    for batch in results:
        findings.extend(batch)
    return findings, len(deps)
