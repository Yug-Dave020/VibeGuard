"""Unit tests for Trivy JSON normalization, graceful degradation, and descriptive finding titles."""

from __future__ import annotations

from pathlib import Path

import pytest
from scanner_static.rule_fallback import run_fallback_static_rules
from scanner_static.semgrep_runner import format_semgrep_title
from trivy_scanner import parse_trivy_output, run_trivy_fs_scan

from shared.schemas.finding import Severity


def test_parse_trivy_output_normalizes_vuln_and_misconfig_and_deduplicates(tmp_path: Path) -> None:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        "FROM node:20-alpine\n"
        "WORKDIR /app\n"
        "COPY . .\n"
        "CMD [\"npm\", \"start\"]\n",
        encoding="utf-8",
    )

    sample_trivy_json = {
        "Results": [
            {
                "Target": "apps/web/package-lock.json",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2025-29927",
                        "PkgName": "next",
                        "InstalledVersion": "14.2.10",
                        "FixedVersion": "14.2.25",
                        "Severity": "CRITICAL",
                        "Title": "Next.js middleware authorization bypass",
                        "CweIDs": ["CWE-287"],
                    },
                    # Exact duplicate entry should be deduplicated.
                    {
                        "VulnerabilityID": "CVE-2025-29927",
                        "PkgName": "next",
                        "InstalledVersion": "14.2.10",
                        "FixedVersion": "14.2.25",
                        "Severity": "CRITICAL",
                        "Title": "Next.js middleware authorization bypass",
                        "CweIDs": ["CWE-287"],
                    },
                ],
            },
            {
                "Target": "Dockerfile",
                "Misconfigurations": [
                    {
                        "ID": "DS002",
                        "Title": "Root user in Dockerfile",
                        "Message": "Specify at least 1 USER command in Dockerfile with non-root user.",
                        "Resolution": "Add 'USER nonroot' to your Dockerfile.",
                        "Severity": "HIGH",
                        "Status": "FAIL",
                        "CauseMetadata": {"StartLine": 4, "EndLine": 4},
                    },
                    {
                        "ID": "DS026",
                        "Title": "Passing healthcheck rule",
                        "Severity": "LOW",
                        "Status": "PASS",
                        "CauseMetadata": {"StartLine": 1, "EndLine": 1},
                    },
                ],
            },
        ]
    }

    findings = parse_trivy_output(sample_trivy_json, repo_dir=tmp_path)
    assert len(findings) == 2

    cve_finding = next(f for f in findings if f.category == "Supply Chain")
    assert cve_finding.title == "CVE: next (CVE-2025-29927)"
    assert cve_finding.severity == Severity.CRITICAL
    assert cve_finding.cwe == "CWE-287"
    assert cve_finding.source_file == "apps/web/package-lock.json"
    assert "14.2.10" in cve_finding.evidence and "14.2.25" in cve_finding.evidence
    assert "14.2.25" in cve_finding.remediation_strategy

    iac_finding = next(f for f in findings if f.category == "Infrastructure")
    assert iac_finding.title == "IaC: Root user in Dockerfile"
    assert iac_finding.severity == Severity.HIGH
    assert iac_finding.source_file == "Dockerfile"
    assert iac_finding.line_range.start == 4
    assert "USER nonroot" in iac_finding.remediation_strategy
    assert "4 |" in iac_finding.evidence


@pytest.mark.asyncio
async def test_run_trivy_fs_scan_degrades_gracefully_when_binary_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("trivy_scanner.shutil.which", lambda _: None)
    findings, available = await run_trivy_fs_scan(tmp_path)
    assert findings == []
    assert available is False


def test_descriptive_title_formatting_for_rls_and_semgrep_rules(tmp_path: Path) -> None:
    sql_file = tmp_path / "001_init.sql"
    sql_file.write_text("CREATE TABLE public.job_listings (\n  id uuid primary key\n);\n", encoding="utf-8")

    fallback_findings = run_fallback_static_rules(tmp_path)
    assert len(fallback_findings) == 1
    assert fallback_findings[0].title == "Missing RLS: job_listings"
    assert fallback_findings[0].cwe == "CWE-862"

    assert (
        format_semgrep_title(
            "rules.vibeguard.supabase.missing-rls-migration",
            {"title": "Missing RLS"},
            "> 1 | CREATE TABLE public.user_profiles (",
        )
        == "Missing RLS: user_profiles"
    )
    assert (
        format_semgrep_title(
            "rules.vibeguard.nextjs.route-handler-missing-auth",
            {"title": "Missing Route Auth"},
            "> 5 | export async function DELETE(req: Request) {",
        )
        == "Missing Route Auth: DELETE"
    )
    assert (
        format_semgrep_title(
            "rules.vibeguard.api.fastapi-cors-wildcard-credentials",
            {"title": "Wildcard CORS Origin"},
            "",
        )
        == "Wildcard CORS Origin"
    )
