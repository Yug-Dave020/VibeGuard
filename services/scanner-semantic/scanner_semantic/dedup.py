"""Findings deduplication engine collapsing static and semantic overlaps."""

from __future__ import annotations

from shared.schemas.finding import Finding
from shared.schemas.scoring import SEVERITY_SORT_ORDER

_CWE_FAMILIES: dict[str, str] = {
    "CWE-284": "access_control",
    "CWE-285": "access_control",
    "CWE-306": "access_control",
    "CWE-639": "access_control",
    "CWE-732": "access_control",
    "CWE-862": "access_control",
    "CWE-863": "access_control",
    "CWE-89": "sql_injection",
    "CWE-798": "secrets",
    "CWE-915": "mass_assignment",
    "CWE-942": "cors",
    "CWE-601": "open_redirect",
    "CWE-200": "info_exposure",
    "CWE-538": "info_exposure",
}


def _normalize_path(source_file: str) -> str:
    return source_file.strip().replace("\\", "/").lstrip("./").lower()


def _cwe_family(cwe: str | None) -> str | None:
    if not cwe:
        return None
    upper = cwe.strip().upper()
    return _CWE_FAMILIES.get(upper, upper)


def _lines_overlap(a: Finding, b: Finding, tolerance: int) -> bool:
    return (
        a.line_range.start - tolerance <= b.line_range.end
        and b.line_range.start - tolerance <= a.line_range.end
    )


def _same_weakness_group(a: Finding, b: Finding) -> bool:
    fam_a = _cwe_family(a.cwe)
    fam_b = _cwe_family(b.cwe)
    if fam_a and fam_b:
        return fam_a == fam_b
    return a.category.strip().lower() == b.category.strip().lower()


def _merge_pair(static_finding: Finding, semantic_finding: Finding) -> Finding:
    """Merge an overlapping static and semantic finding, preserving highest severity and richest guidance."""
    stronger_severity = (
        semantic_finding.severity
        if SEVERITY_SORT_ORDER[semantic_finding.severity] < SEVERITY_SORT_ORDER[static_finding.severity]
        else static_finding.severity
    )
    # Keep concrete line-numbered static snippet while adopting semantic attack scenario & tailored prompt.
    evidence = static_finding.evidence if "|" in static_finding.evidence else semantic_finding.evidence
    attack_scenario = semantic_finding.attack_scenario or static_finding.attack_scenario
    fix_prompt = (
        semantic_finding.fix_prompt
        if len(semantic_finding.fix_prompt) >= len(static_finding.fix_prompt)
        else static_finding.fix_prompt
    )
    title = static_finding.title or semantic_finding.title
    cwe = static_finding.cwe or semantic_finding.cwe

    return static_finding.model_copy(
        update={
            "title": title,
            "cwe": cwe,
            "severity": stronger_severity,
            "evidence": evidence,
            "attack_scenario": attack_scenario,
            "fix_prompt": fix_prompt,
        }
    )


def deduplicate_static_and_semantic(
    static_findings: list[Finding],
    semantic_findings: list[Finding],
    *,
    line_tolerance: int = 5,
) -> list[Finding]:
    """Collapse overlapping static and semantic findings by file path, +/-5 lines, and CWE family."""
    merged: list[Finding] = list(static_findings)

    for sem in semantic_findings:
        sem_path = _normalize_path(sem.source_file)
        matched_idx: int | None = None

        for idx, existing in enumerate(merged):
            if _normalize_path(existing.source_file) != sem_path:
                continue
            if not _lines_overlap(existing, sem, line_tolerance):
                continue
            if not _same_weakness_group(existing, sem):
                continue
            matched_idx = idx
            break

        if matched_idx is not None:
            merged[matched_idx] = _merge_pair(merged[matched_idx], sem)
        else:
            merged.append(sem)

    return merged
