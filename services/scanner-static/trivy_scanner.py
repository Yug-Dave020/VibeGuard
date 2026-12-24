"""Zero-execution Trivy (`trivy fs`) wrapper for dependency CVEs and IaC misconfigurations."""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
from pathlib import Path
from typing import Any

from scanner_static.semgrep_runner import extract_code_snippet

from shared.schemas.finding import Finding, LineRange, Severity
from shared.schemas.scoring import SEVERITY_SORT_ORDER

logger = logging.getLogger(__name__)

_TRIVY_SEVERITY_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.LOW,
}

MAX_VULN_FINDINGS = 30
MAX_MISCONFIG_FINDINGS = 30


def _map_severity(raw: object) -> Severity:
    return _TRIVY_SEVERITY_MAP.get(str(raw or "LOW").upper(), Severity.LOW)


def _extract_first_cwe(raw_cwes: object) -> str | None:
    if not isinstance(raw_cwes, list):
        return None
    for item in raw_cwes:
        candidate = str(item).strip().upper()
        if candidate.startswith("CWE-") and candidate[4:].isdigit():
            return candidate
    return None


def _normalize_target_path(raw_target: str, repo_dir: Path | None) -> str:
    cleaned = raw_target.strip().replace("\\", "/")
    if not cleaned:
        return "unknown"
    if repo_dir is not None:
        target_path = Path(cleaned)
        if target_path.is_absolute():
            try:
                return target_path.relative_to(repo_dir.resolve()).as_posix()
            except ValueError:
                return target_path.as_posix()
    return cleaned.lstrip("./")


def parse_trivy_output(
    payload: dict[str, Any],
    repo_dir: Path | None = None,
    *,
    max_vulns: int = MAX_VULN_FINDINGS,
    max_misconfigs: int = MAX_MISCONFIG_FINDINGS,
) -> list[Finding]:
    """Normalize Trivy JSON output into unified VibeGuard Finding objects."""
    raw_results = payload.get("Results")
    if not isinstance(raw_results, list):
        return []

    vuln_findings: list[Finding] = []
    misconfig_findings: list[Finding] = []
    seen_vulns: set[tuple[str, str, str]] = set()
    seen_misconfigs: set[tuple[str, str, int]] = set()

    for result in raw_results:
        if not isinstance(result, dict):
            continue
        rel_target = _normalize_target_path(str(result.get("Target") or ""), repo_dir)

        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("VulnerabilityID") or "").strip()
            pkg_name = str(vuln.get("PkgName") or "").strip()
            if not vuln_id or not pkg_name:
                continue

            dedup_key = (pkg_name.lower(), vuln_id.upper(), rel_target)
            if dedup_key in seen_vulns:
                continue
            seen_vulns.add(dedup_key)

            installed = str(vuln.get("InstalledVersion") or "unknown").strip()
            fixed = str(vuln.get("FixedVersion") or "").strip()
            summary = str(vuln.get("Title") or vuln.get("Description") or "").strip()
            severity = _map_severity(vuln.get("Severity"))
            cwe = _extract_first_cwe(vuln.get("CweIDs"))

            fix_status = f"Fixed: {fixed}" if fixed else "No upstream fix version published yet"
            evidence_parts = [f"{vuln_id} in {pkg_name}@{installed} ({fix_status})."]
            if summary:
                evidence_parts.append(summary[:240])

            if fixed:
                remediation = (
                    f"Upgrade {pkg_name} from {installed} to {fixed} (or later) in {rel_target} "
                    "and regenerate your lockfile."
                )
                fix_prompt = (
                    f"Update dependency '{pkg_name}' in {rel_target} from {installed} to {fixed} "
                    f"to remediate {vuln_id}."
                )
            else:
                remediation = (
                    f"No fixed release is available for {pkg_name}@{installed} ({vuln_id}); "
                    "evaluate an alternative dependency or apply runtime mitigations."
                )
                fix_prompt = (
                    f"Audit usage of vulnerable package '{pkg_name}@{installed}' ({vuln_id}) in "
                    f"{rel_target} and migrate to a patched alternative if exposed."
                )

            vuln_findings.append(
                Finding(
                    title=f"CVE: {pkg_name} ({vuln_id})",
                    category="Supply Chain",
                    cwe=cwe,
                    severity=severity,
                    source_file=rel_target,
                    line_range=LineRange(start=1, end=1),
                    evidence=" ".join(evidence_parts),
                    remediation_strategy=remediation,
                    fix_prompt=fix_prompt,
                )
            )

        for misconfig in result.get("Misconfigurations") or []:
            if not isinstance(misconfig, dict):
                continue
            # Only flag failed misconfiguration checks.
            status_val = str(misconfig.get("Status") or "FAIL").upper()
            if status_val not in {"FAIL", ""}:
                continue

            mc_id = str(misconfig.get("ID") or misconfig.get("AVDID") or "IAC").strip()
            mc_title = str(misconfig.get("Title") or mc_id).strip()
            message = str(misconfig.get("Message") or misconfig.get("Description") or mc_title).strip()
            resolution = str(
                misconfig.get("Resolution")
                or "Follow least-privilege infrastructure hardening practices for this resource."
            ).strip()
            severity = _map_severity(misconfig.get("Severity"))

            cause = misconfig.get("CauseMetadata") if isinstance(misconfig.get("CauseMetadata"), dict) else {}
            start_line = max(1, int(cause.get("StartLine") or 1))
            end_line = max(start_line, int(cause.get("EndLine") or start_line))

            dedup_key = (rel_target, mc_id, start_line)
            if dedup_key in seen_misconfigs:
                continue
            seen_misconfigs.add(dedup_key)

            snippet = ""
            if repo_dir is not None:
                candidate_file = (repo_dir / rel_target).resolve()
                try:
                    candidate_file.relative_to(repo_dir.resolve())
                    if candidate_file.is_file():
                        snippet = extract_code_snippet(candidate_file, start_line, end_line)
                except ValueError:
                    snippet = ""

            evidence = f"{message}\n{snippet}" if snippet else message
            misconfig_findings.append(
                Finding(
                    title=f"IaC: {mc_title}",
                    category="Infrastructure",
                    cwe=None,
                    severity=severity,
                    source_file=rel_target,
                    line_range=LineRange(start=start_line, end=end_line),
                    evidence=evidence,
                    remediation_strategy=resolution,
                    fix_prompt=(
                        f"Fix infrastructure misconfiguration '{mc_title}' ({mc_id}) in {rel_target} "
                        f"around line {start_line}: {resolution}"
                    ),
                )
            )

    vuln_findings.sort(key=lambda f: (SEVERITY_SORT_ORDER[f.severity], f.source_file, f.title))
    misconfig_findings.sort(key=lambda f: (SEVERITY_SORT_ORDER[f.severity], f.source_file, f.line_range.start))

    return vuln_findings[:max_vulns] + misconfig_findings[:max_misconfigs]


async def run_trivy_fs_scan(
    repo_dir: Path,
    *,
    timeout_seconds: float = 60.0,
) -> tuple[list[Finding], bool]:
    """Run `trivy fs` on repo_dir without shell execution. Degrades gracefully if unavailable."""
    trivy_bin = shutil.which("trivy")
    if not trivy_bin:
        logger.warning("Trivy binary not found in PATH; skipping Trivy vuln/misconfig scan.")
        return [], False

    cmd = [
        trivy_bin,
        "fs",
        "--scanners",
        "vuln,misconfig",
        "--format",
        "json",
        "--quiet",
        "--no-progress",
        str(repo_dir),
    ]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except OSError as exc:
        logger.warning("Failed to launch trivy subprocess: %s", exc)
        return [], False

    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout_seconds)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        logger.warning("Trivy scan timed out after %.1fs; degrading gracefully.", timeout_seconds)
        return [], True

    if proc.returncode != 0:
        err_preview = stderr.decode("utf-8", errors="replace").strip().splitlines()
        reason = err_preview[-1] if err_preview else f"exit code {proc.returncode}"
        logger.warning("Trivy scan exited non-zero (%s); degrading gracefully.", reason)
        return [], True

    if not stdout:
        return [], True

    try:
        payload = json.loads(stdout.decode("utf-8", errors="replace"))
    except ValueError as exc:
        logger.warning("Trivy emitted invalid JSON (%s); degrading gracefully.", exc)
        return [], True

    if not isinstance(payload, dict):
        return [], True

    return parse_trivy_output(payload, repo_dir=repo_dir), True
