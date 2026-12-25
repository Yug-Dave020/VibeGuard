"""Semgrep OSS subprocess runner and code snippet normalization."""

from __future__ import annotations

import asyncio
import json
import re
import shutil
from pathlib import Path
from typing import Any

from scanner_static.filters import SEMGREP_TEST_EXCLUDES, is_test_fixture_path
from shared.schemas.finding import Finding, LineRange, Severity

_CREATE_TABLE_NAME_RE = re.compile(
    r"(?i)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([a-zA-Z_][a-zA-Z0-9_]*)"
)
_ROUTE_METHOD_RE = re.compile(r"export\s+async\s+function\s+(POST|PUT|PATCH|DELETE)\b")

_SEMGREP_SEVERITY_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "ERROR": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "WARNING": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.LOW,
}


def default_rules_dir() -> Path:
    """Locate the bundled services/scanner-static/rules directory in Docker or monorepo layouts."""
    here = Path(__file__).resolve()
    candidates = (
        here.parent.parent / "rules",
        Path("/app/rules"),
        Path("/app/services/scanner-static/rules"),
    )
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return candidates[0]


def extract_code_snippet(
    file_path: Path,
    start_line: int,
    end_line: int,
    *,
    context_lines: int = 2,
    max_lines: int = 12,
) -> str:
    """Read numbered source lines around a finding for code-context display."""
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    if not lines:
        return ""

    lo = max(1, start_line - context_lines)
    hi = min(len(lines), max(end_line, start_line) + context_lines)
    if hi - lo + 1 > max_lines:
        hi = lo + max_lines - 1

    width = len(str(hi))
    formatted: list[str] = []
    for line_no in range(lo, hi + 1):
        marker = ">" if start_line <= line_no <= end_line else " "
        formatted.append(f"{marker} {line_no:>{width}} | {lines[line_no - 1][:220]}")
    return "\n".join(formatted)


def format_semgrep_title(check_id: str, metadata: dict[str, Any], snippet: str) -> str:
    """Derive a concise, specific triage title from Semgrep rule ID, metadata, and matched code."""
    base_title = str(metadata.get("title") or "").strip()
    rule_leaf = check_id.rsplit(".", 1)[-1].lower()

    if "missing-rls" in rule_leaf:
        match = _CREATE_TABLE_NAME_RE.search(snippet)
        if match:
            return f"Missing RLS: {match.group(1)}"
        return "Missing RLS"

    if "route-handler-missing-auth" in rule_leaf:
        match = _ROUTE_METHOD_RE.search(snippet)
        if match:
            return f"Missing Route Auth: {match.group(1)}"
        return "Missing Route Auth"

    if base_title:
        return base_title

    cleaned = rule_leaf.replace("-", " ").replace("_", " ").strip()
    return cleaned.title() if cleaned else "Static Security Finding"


def _normalize_semgrep_result(result: dict[str, Any], repo_root: Path) -> Finding | None:
    raw_path = str(result.get("path") or "")
    if not raw_path:
        return None

    full_path = Path(raw_path)
    if not full_path.is_absolute():
        full_path = (repo_root / raw_path).resolve()

    try:
        rel_path = full_path.relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        rel_path = Path(raw_path).as_posix()

    if is_test_fixture_path(rel_path):
        return None

    start_line = max(1, int(result.get("start", {}).get("line", 1)))
    end_line = max(start_line, int(result.get("end", {}).get("line", start_line)))

    extra = result.get("extra") or {}
    metadata = extra.get("metadata") or {}
    check_id = str(result.get("check_id") or "")
    message = str(extra.get("message") or check_id or "Static analysis finding.")

    sev_raw = str(metadata.get("severity") or extra.get("severity") or "MEDIUM").upper()
    severity = _SEMGREP_SEVERITY_MAP.get(sev_raw, Severity.MEDIUM)

    category = str(metadata.get("category") or "static_analysis")
    cwe_raw = metadata.get("cwe")
    cwe: str | None = None
    if isinstance(cwe_raw, list) and cwe_raw:
        cwe_raw = cwe_raw[0]
    if isinstance(cwe_raw, str):
        cwe_candidate = cwe_raw.split(":")[0].strip().upper()
        if cwe_candidate.startswith("CWE-") and cwe_candidate[4:].isdigit():
            cwe = cwe_candidate

    snippet = extract_code_snippet(full_path, start_line, end_line)
    title = format_semgrep_title(check_id, metadata, snippet)
    evidence = f"{message}\n{snippet}" if snippet else message

    remediation = str(
        metadata.get("remediation")
        or "Review and remediate the flagged code pattern according to least-privilege security practices."
    )
    fix_prompt = str(
        metadata.get("fix_prompt")
        or f"Fix the security issue in {rel_path} lines {start_line}-{end_line}: {message}"
    )

    return Finding(
        title=title,
        category=category,
        cwe=cwe,
        severity=severity,
        source_file=rel_path,
        line_range=LineRange(start=start_line, end=end_line),
        evidence=evidence,
        remediation_strategy=remediation,
        fix_prompt=fix_prompt,
    )


async def run_semgrep_scan(
    repo_root: Path,
    rules_dir: Path | None = None,
    *,
    timeout_seconds: float = 60.0,
) -> tuple[list[Finding], bool]:
    """Execute Semgrep OSS against repo_root. Returns (findings, semgrep_available)."""
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin:
        return [], False

    target_rules = rules_dir or default_rules_dir()
    if not target_rules.exists():
        return [], True

    cmd = [
        semgrep_bin,
        "--config",
        str(target_rules),
        "--json",
        "--quiet",
        "--no-git-ignore",
        "--metrics=off",
        "--timeout",
        "15",
        *(f"--exclude={pattern}" for pattern in SEMGREP_TEST_EXCLUDES),
        str(repo_root),
    ]

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_seconds)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return [], True

    if not stdout:
        return [], True

    try:
        payload = json.loads(stdout.decode("utf-8", errors="replace"))
    except ValueError:
        return [], True

    findings: list[Finding] = []
    for raw_result in payload.get("results", []):
        if isinstance(raw_result, dict):
            normalized = _normalize_semgrep_result(raw_result, repo_root)
            if normalized is not None:
                findings.append(normalized)
    return findings, True
