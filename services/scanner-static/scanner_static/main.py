"""Minimal boilerplate entrypoint for the static scanner service.

Scanning logic (Semgrep OSS, secret entropy analysis, and npm/PyPI registry checks)
will be implemented in a subsequent phase.
"""

from __future__ import annotations

from pathlib import Path

from shared.schemas.finding import Finding


def run_static_scan(repo_path: Path) -> list[Finding]:
    """Placeholder interface returning an empty findings list until Phase 2."""
    _ = repo_path
    return []
