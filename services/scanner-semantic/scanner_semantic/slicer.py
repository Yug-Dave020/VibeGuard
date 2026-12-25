"""AST and smart context file slicer targeting high-risk security surfaces.

Selects API routes, auth/middleware configs, DB migrations/schemas, and state
mutations while stripping comments, SVG blobs, and minified noise—preserving
exact 1-indexed source line numbers for accurate LLM finding citations.
"""

from __future__ import annotations

import ast
import io
import os
import re
import tokenize
from dataclasses import dataclass
from pathlib import Path

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".next",
        "node_modules",
        "dist",
        "build",
        "out",
        ".venv",
        "venv",
        "__pycache__",
        ".turbo",
        "coverage",
        "public",
        "assets",
        "__tests__",
        "tests",
        "test",
    }
)

_ALLOWED_EXTENSIONS: frozenset[str] = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".sql", ".prisma"})
_IGNORED_FILE_PATTERNS = re.compile(
    r"(?:\.min\.|\.d\.ts$|\.test\.|\.spec\.|\.stories\.|^test_[^/]+\.py$|_test\.py$|package-lock\.json|yarn\.lock|pnpm-lock\.yaml)",
    re.IGNORECASE,
)

_ROUTE_PATH_RE = re.compile(
    r"(?:^|/)(?:app/api|pages/api|api|routes|routers|controllers|endpoints)/|(?:^|/)route\.[jt]sx?$",
    re.IGNORECASE,
)
_AUTH_PATH_RE = re.compile(
    r"(?:^|/)(?:auth|middleware|session|guard|rbac|permissions?|jwt|oauth|security)[^/]*\.[a-z]+$",
    re.IGNORECASE,
)
_DB_SCHEMA_PATH_RE = re.compile(
    r"(?:^|/)(?:migrations?/|prisma/schema\.prisma$|.*(?:schema|models?|database|supabase)[^/]*\.[a-z]+$)",
    re.IGNORECASE,
)
_MUTATION_HINT_RE = re.compile(
    r"""(?:"use server"|'use server'|\.(?:create|update|delete|upsert|insert|save|commit)\s*\(|export\s+async\s+function\s+(?:POST|PUT|PATCH|DELETE)|@(?:app|router)\.(?:post|put|patch|delete)\s*\()"""
)

_SVG_BLOCK_RE = re.compile(r"<svg\b[^>]*>.*?</svg>", re.IGNORECASE | re.DOTALL)
_DATA_URI_RE = re.compile(r"""data:[a-z0-9.+-]+/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=]{64,}""", re.IGNORECASE)
_C_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_JS_LINE_COMMENT_RE = re.compile(r"(?<!:)//[^\n]*")
_SQL_LINE_COMMENT_RE = re.compile(r"--[^\n]*")

DEFAULT_MAX_FILES = 16
DEFAULT_MAX_FILE_CHARS = 4_500
DEFAULT_MAX_TOTAL_CHARS = 32_000
MAX_RAW_FILE_BYTES = 256_000


@dataclass(frozen=True)
class ContextSlice:
    rel_path: str
    surface_type: str
    priority: int
    line_count: int
    numbered_content: str

    @property
    def char_count(self) -> int:
        return len(self.numbered_content)


def _classify_surface(rel_posix: str, raw_content: str) -> tuple[str, int] | None:
    if _ROUTE_PATH_RE.search(rel_posix):
        return ("api_route", 1)
    if _AUTH_PATH_RE.search(rel_posix):
        return ("auth_config", 2)
    if _DB_SCHEMA_PATH_RE.search(rel_posix):
        return ("db_migration_or_schema", 3)
    if _MUTATION_HINT_RE.search(raw_content):
        return ("state_mutation", 4)
    return None


def _preserve_newlines(match: re.Match[str]) -> str:
    return "\n" * match.group(0).count("\n")


def _strip_python_noise(source: str) -> list[tuple[int, str]]:
    """Strip comments and standalone docstrings using Python AST + tokenize while preserving line numbers."""
    docstring_lines: set[int] = set()
    try:
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
                first = node.body[0]
                if (
                    isinstance(first, ast.Expr)
                    and isinstance(first.value, ast.Constant)
                    and isinstance(first.value.value, str)
                ):
                    start = getattr(first, "lineno", 0)
                    end = getattr(first, "end_lineno", start)
                    docstring_lines.update(range(start, end + 1))
    except SyntaxError:
        pass

    lines = source.splitlines()
    comment_spans: dict[int, int] = {}
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for tok in tokens:
            if tok.type == tokenize.COMMENT:
                line_no, col = tok.start
                comment_spans.setdefault(line_no, col)
    except (tokenize.TokenError, IndentationError):
        pass

    cleaned: list[tuple[int, str]] = []
    for line_no, raw_line in enumerate(lines, start=1):
        if line_no in docstring_lines:
            continue
        line = raw_line[: comment_spans[line_no]] if line_no in comment_spans else raw_line
        stripped = line.rstrip()
        if not stripped or len(stripped) > 400:
            continue
        cleaned.append((line_no, stripped))
    return cleaned


def _strip_c_style_or_sql_noise(source: str, *, is_sql: bool) -> list[tuple[int, str]]:
    """Strip comments, inline SVGs, data URIs, and minified lines while keeping 1-indexed line numbers."""
    text = _SVG_BLOCK_RE.sub(_preserve_newlines, source)
    text = _DATA_URI_RE.sub("<data-uri-omitted>", text)
    text = _C_BLOCK_COMMENT_RE.sub(_preserve_newlines, text)
    if is_sql:
        text = _SQL_LINE_COMMENT_RE.sub("", text)
    else:
        text = _JS_LINE_COMMENT_RE.sub("", text)

    cleaned: list[tuple[int, str]] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.rstrip()
        if not stripped or len(stripped) > 400:
            continue
        cleaned.append((line_no, stripped))
    return cleaned


def _format_numbered_lines(lines: list[tuple[int, str]], max_chars: int) -> str:
    if not lines:
        return ""
    width = len(str(lines[-1][0]))
    rendered: list[str] = []
    total = 0
    for line_no, text in lines:
        row = f"{line_no:>{width}} | {text}"
        if total + len(row) + 1 > max_chars:
            rendered.append("... [truncated for context budget]")
            break
        rendered.append(row)
        total += len(row) + 1
    return "\n".join(rendered)


def build_context_slices(
    repo_root: Path,
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_chars: int = DEFAULT_MAX_FILE_CHARS,
    max_total_chars: int = DEFAULT_MAX_TOTAL_CHARS,
) -> list[ContextSlice]:
    """Select and clean high-risk repository files within a strict LLM token/character budget."""
    candidates: list[tuple[int, str, Path, str, str]] = []

    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for filename in sorted(filenames):
            if _IGNORED_FILE_PATTERNS.search(filename):
                continue
            path = Path(dirpath) / filename
            if path.is_symlink() or path.suffix.lower() not in _ALLOWED_EXTENSIONS:
                continue
            try:
                if path.stat().st_size > MAX_RAW_FILE_BYTES:
                    continue
                raw = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            rel_posix = path.relative_to(repo_root).as_posix()
            classified = _classify_surface(rel_posix, raw)
            if classified is None:
                continue
            surface_type, priority = classified
            candidates.append((priority, rel_posix, path, surface_type, raw))

    candidates.sort(key=lambda item: (item[0], item[1]))

    slices: list[ContextSlice] = []
    total_chars = 0

    for priority, rel_posix, path, surface_type, raw in candidates:
        if len(slices) >= max_files or total_chars >= max_total_chars:
            break

        suffix = path.suffix.lower()
        if suffix == ".py":
            cleaned_lines = _strip_python_noise(raw)
        else:
            cleaned_lines = _strip_c_style_or_sql_noise(raw, is_sql=(suffix == ".sql"))

        if not cleaned_lines:
            continue

        remaining = min(max_file_chars, max_total_chars - total_chars)
        if remaining < 200:
            break

        numbered = _format_numbered_lines(cleaned_lines, max_chars=remaining)
        if not numbered:
            continue

        slices.append(
            ContextSlice(
                rel_path=rel_posix,
                surface_type=surface_type,
                priority=priority,
                line_count=len(cleaned_lines),
                numbered_content=numbered,
            )
        )
        total_chars += len(numbered)

    return slices
