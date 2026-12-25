"""Shared path filters for excluding test fixtures from static and secret scans."""

from __future__ import annotations

import re
from pathlib import Path

TEST_DIR_NAMES: frozenset[str] = frozenset(
    {
        "tests",
        "test",
        "__tests__",
        "__fixtures__",
    }
)

SEMGREP_TEST_EXCLUDES: tuple[str, ...] = (
    "tests",
    "**/tests/**",
    "test",
    "**/test/**",
    "__tests__",
    "**/__tests__/**",
    "test_*.py",
    "*_test.py",
    "*.test.*",
    "*.spec.*",
    "**/scanner-static/rules/**",
    "**/scanner_static/rules/**",
    "**/scanner_static/rule_fallback.py",
)

_TEST_FILENAME_RE = re.compile(
    r"(?:^test_[^/]+\.py$|_test\.py$|\.(?:test|spec)\.[^./]+$)",
    re.IGNORECASE,
)

_RULE_DEFINITION_PATH_RE = re.compile(
    r"(?:^|/)(?:scanner[-_]static/(?:scanner_static/)?rules/|scanner_static/rule_fallback\.py$)",
    re.IGNORECASE,
)


def is_rule_definition_path(path: str | Path) -> bool:
    """Return True if path points to VibeGuard's own static rule definitions."""
    raw = str(path).strip()
    if not raw or raw.startswith(("http://", "https://")):
        return False
    normalized = raw.replace("\\", "/").lstrip("./")
    return bool(_RULE_DEFINITION_PATH_RE.search(normalized))


def is_test_fixture_path(path: str | Path) -> bool:
    """Return True if a repository-relative path points to a test fixture or rule definition."""
    raw = str(path).strip()
    if not raw or raw.startswith(("http://", "https://")):
        return False

    normalized = raw.replace("\\", "/").lstrip("./")
    if is_rule_definition_path(normalized):
        return True
    parts = [part for part in normalized.split("/") if part]
    if not parts:
        return False

    if any(part.lower() in TEST_DIR_NAMES for part in parts[:-1]):
        return True

    filename = parts[-1]
    return bool(_TEST_FILENAME_RE.search(filename))
