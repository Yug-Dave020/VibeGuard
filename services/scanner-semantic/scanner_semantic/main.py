"""Minimal boilerplate entrypoint for the semantic scanner service.

LLM security auditing and product uniqueness/UX evaluation will be implemented
in a subsequent phase.
"""

from __future__ import annotations

from pathlib import Path

from shared.schemas.finding import Finding, ProductUniquenessReport


def run_semantic_security_audit(repo_path: Path) -> list[Finding]:
    """Placeholder interface for semantic vulnerability auditing."""
    _ = repo_path
    return []


def run_product_uniqueness_analysis(repo_path: Path) -> ProductUniquenessReport:
    """Placeholder interface for product uniqueness and UX quality analysis."""
    _ = repo_path
    return ProductUniquenessReport()
