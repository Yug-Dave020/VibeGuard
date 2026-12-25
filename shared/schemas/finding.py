"""Unified Finding and ScanReport schemas (Pydantic v2) for VibeGuard.

Keeps Security Audit findings and Product & Uniqueness evaluation strictly
separated as distinct top-level objects on ScanReport.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Severity(str, Enum):
    """Normalized severity levels for security findings."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class SecurityGrade(str, Enum):
    """Letter grade derived from the 0-100 security score."""

    A = "A"
    B = "B"
    C = "C"
    D = "D"
    F = "F"


class ScanStatus(str, Enum):
    """Lifecycle status of a VibeGuard scan job."""

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class LineRange(BaseModel):
    """1-indexed inclusive source line range."""

    model_config = ConfigDict(extra="forbid")

    start: int = Field(..., ge=1, description="1-indexed inclusive starting line number.")
    end: int = Field(..., ge=1, description="1-indexed inclusive ending line number.")

    @model_validator(mode="after")
    def validate_bounds(self) -> LineRange:
        if self.end < self.start:
            raise ValueError("line_range.end must be greater than or equal to line_range.start")
        return self


class Finding(BaseModel):
    """Unified Finding Schema emitted by static and semantic security scanners."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(
        default_factory=lambda: str(uuid4()),
        min_length=1,
        description="Unique identifier for the finding.",
    )
    title: str = Field(
        default="",
        description="Concise, human-readable finding title for rapid triage.",
    )
    category: str = Field(
        ...,
        min_length=1,
        description="Finding category (e.g., http_posture, secret_exposure, exposed_endpoint, injection).",
    )
    cwe: str | None = Field(
        default=None,
        pattern=r"^CWE-\d+$",
        description="Common Weakness Enumeration identifier, when applicable (e.g., CWE-89).",
    )
    severity: Severity = Field(
        ...,
        description="Severity rating: LOW, MEDIUM, HIGH, or CRITICAL.",
    )
    source_file: str = Field(
        ...,
        min_length=1,
        description="Repository-relative path or URL resource where the finding was observed.",
    )
    line_range: LineRange = Field(
        ...,
        description="1-indexed inclusive line range in source_file.",
    )
    evidence: str = Field(
        ...,
        min_length=1,
        description="Concrete code snippet, header value, or redacted artifact demonstrating the issue.",
    )
    attack_scenario: str = Field(
        default="",
        description="Plain-English step-by-step description of how an attacker can leverage the flaw.",
    )
    remediation_strategy: str = Field(
        ...,
        min_length=1,
        description="Actionable technical remediation guidance.",
    )
    fix_prompt: str = Field(
        ...,
        min_length=1,
        description="Ready-to-use prompt an engineer can paste into an AI coding assistant to fix the finding.",
    )


class SecurityAuditReport(BaseModel):
    """Top-level Security Audit section of a ScanReport."""

    model_config = ConfigDict(extra="forbid")

    overall_risk_score: float | None = Field(
        default=None,
        ge=0.0,
        le=100.0,
        description="Aggregate security risk score from 0 (lowest risk) to 100 (highest risk).",
    )
    security_score: float | None = Field(
        default=None,
        ge=0.0,
        le=100.0,
        description="Aggregate security posture score from 0 (worst) to 100 (best).",
    )
    grade: SecurityGrade | None = Field(
        default=None,
        description="Overall security letter grade (A-F) derived from security_score.",
    )
    summary: str = Field(
        default="",
        description="Executive summary of the security posture.",
    )
    findings: list[Finding] = Field(
        default_factory=list,
        description="Unified security findings from static and semantic scanners.",
    )


class ProductUniquenessReport(BaseModel):
    """Top-level Product & Uniqueness Report section of a ScanReport.

    Strictly isolated from SecurityAuditReport so product/UX evaluations
    never mix with vulnerability findings.
    """

    model_config = ConfigDict(extra="forbid")

    meaningfulness_score: int = Field(
        ...,
        ge=0,
        le=100,
        description="Problem clarity and real-world utility score (0-100).",
    )
    uniqueness_score: int = Field(
        ...,
        ge=0,
        le=100,
        description="Product originality and differentiation score (0-100).",
    )
    modernity_score: int = Field(
        ...,
        ge=0,
        le=100,
        description="UX readiness, state architecture, accessibility, and polish score (0-100).",
    )
    security_posture_score: int = Field(
        ...,
        ge=0,
        le=100,
        description="Deterministic security score computed by backend Phase 2 + Phase 3 audits (0-100).",
    )
    verdict: str = Field(
        ...,
        min_length=1,
        description="Concise executive product evaluation (max 3 sentences).",
    )
    strengths: list[str] = Field(
        default_factory=list,
        description="Notable implementations and engineering wins.",
    )
    market_risks: list[str] = Field(
        default_factory=list,
        description="Functional gaps, missing guardrails, and scalability or differentiation risks.",
    )


class ScanReport(BaseModel):
    """Top-level scan report with strictly separated Security Audit and Product & Uniqueness objects."""

    model_config = ConfigDict(extra="forbid")

    scan_id: str = Field(
        default_factory=lambda: str(uuid4()),
        min_length=1,
        description="Unique identifier for the scan execution.",
    )
    target: str = Field(
        ...,
        min_length=1,
        description="Target repository or application URL scanned.",
    )
    status: ScanStatus = Field(
        default=ScanStatus.PENDING,
        description="Current lifecycle status of the scan.",
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="UTC timestamp when the scan was created.",
    )
    completed_at: datetime | None = Field(
        default=None,
        description="UTC timestamp when the scan finished, if completed or failed.",
    )
    security_audit: SecurityAuditReport = Field(
        default_factory=SecurityAuditReport,
        description="Dedicated Security Audit object containing vulnerability findings.",
    )
    product_uniqueness_report: ProductUniquenessReport | None = Field(
        default=None,
        description="Dedicated Product & Uniqueness Report object (optional/nullable for backward compatibility).",
    )
