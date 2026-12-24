"""Shared security score (0-100), risk score, and A-F letter grade computation."""

from __future__ import annotations

from collections import Counter

from shared.schemas.finding import Finding, SecurityGrade, Severity

_SEVERITY_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 30.0,
    Severity.HIGH: 15.0,
    Severity.MEDIUM: 7.0,
    Severity.LOW: 3.0,
}

SEVERITY_SORT_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


def grade_for_score(security_score: float) -> SecurityGrade:
    if security_score >= 90.0:
        return SecurityGrade.A
    if security_score >= 80.0:
        return SecurityGrade.B
    if security_score >= 70.0:
        return SecurityGrade.C
    if security_score >= 55.0:
        return SecurityGrade.D
    return SecurityGrade.F


def compute_security_scores(findings: list[Finding]) -> tuple[float, float, SecurityGrade, str]:
    """Return (security_score, overall_risk_score, grade, summary) from findings."""
    total_deduction = sum(_SEVERITY_WEIGHTS[f.severity] for f in findings)
    security_score = round(max(0.0, 100.0 - total_deduction), 1)
    overall_risk_score = round(100.0 - security_score, 1)
    grade = grade_for_score(security_score)

    if not findings:
        summary = "No security issues detected across static analysis, secret scanning, or supply-chain checks."
        return security_score, overall_risk_score, grade, summary

    counts = Counter(f.severity for f in findings)
    parts = [
        f"{counts[sev]} {sev.value.lower()}"
        for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
        if counts[sev]
    ]
    summary = (
        f"Grade {grade.value} ({security_score:.0f}/100) — detected {len(findings)} finding(s): "
        + ", ".join(parts)
        + "."
    )
    return security_score, overall_risk_score, grade, summary
