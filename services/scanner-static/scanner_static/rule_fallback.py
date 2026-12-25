"""Pure-Python static pattern matcher mirroring the VibeGuard Semgrep rulepack.

Ensures Next.js, Supabase SQL/RLS, and Express/FastAPI rules execute deterministically
even in environments where the native Semgrep CLI binary is not installed.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from scanner_static.filters import TEST_DIR_NAMES, is_test_fixture_path
from scanner_static.semgrep_runner import extract_code_snippet
from shared.schemas.finding import Finding, LineRange, Severity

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
        *TEST_DIR_NAMES,
    }
)

_MAX_SOURCE_BYTES = 512_000

_NEXT_MUTATION_EXPORT_RE = re.compile(
    r"export\s+async\s+function\s+(POST|PUT|PATCH|DELETE)\s*\(",
)
_NEXT_AUTH_CALL_RE = re.compile(
    r"\b(?:auth|getServerSession|getSession|getUser|requireAuth|verifyToken|currentUser)\s*\(",
)
_NEXT_DB_MUTATION_RE = re.compile(
    r"\b(?:prisma\.\w+\.\w+|supabase\.from\([^)]+\)\.(?:insert|update|delete|upsert)|db\.(?:insert|update|delete|execute))\s*\(",
)
_USE_CLIENT_RE = re.compile(r"""^\s*["']use client["']\s*;?""", re.MULTILINE)
_CLIENT_SECRET_ENV_RE = re.compile(r"\bprocess\.env\.(?!NEXT_PUBLIC_|NODE_ENV)([A-Z][A-Z0-9_]{2,})\b")
_CLIENT_ADMIN_SDK_RE = re.compile(r"\b(?:supabaseAdmin|prisma)\.\w+")
_NEXT_OPEN_REDIRECT_RE = re.compile(
    r"(?:NextResponse\.redirect|redirect)\s*\(\s*(?:req\.nextUrl\.searchParams\.get|searchParams\.get|[a-zA-Z_]\w*\s*(?:,|\)))",
)
_SEARCH_PARAM_REDIRECT_VAR_RE = re.compile(
    r"(?:const|let)\s+([a-zA-Z_]\w*)\s*=\s*(?:req\.nextUrl\.)?searchParams\.get\([^)]+\)",
)

_SQL_CREATE_TABLE_RE = re.compile(
    r"(?i)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?((?:[a-zA-Z_]\w*\.)?[a-zA-Z_]\w*)\s*\(",
)
_SQL_PUBLIC_WRITE_POLICY_RE = re.compile(
    r"(?is)CREATE\s+POLICY\s+([^\n]+?)\s+ON\s+([^\s]+).*?FOR\s+(INSERT|UPDATE|DELETE|ALL).*?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)",
)
_PY_RAW_SQL_RE = re.compile(
    r"""\.execute\(\s*(?:f["'][^"']*\{[^}]+\}[^"']*["']|["'][^"']*["']\s*(?:%|\+|\.format\())""",
)
_TS_RAW_SQL_RE = re.compile(
    r"""(?:\$queryRawUnsafe|\$executeRawUnsafe|\.query)\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`""",
)

_FASTAPI_CORS_RE = re.compile(
    r"""(?s)add_middleware\s*\(\s*CORSMiddleware\s*,[^)]*allow_origins\s*=\s*\[\s*["']\*["'][^)]*allow_credentials\s*=\s*True""",
)
_EXPRESS_CORS_RE = re.compile(
    r"""(?s)cors\s*\(\s*\{[^}]*origin\s*:\s*(?:["']\*["']|true)[^}]*credentials\s*:\s*true""",
)
_PY_MODEL_DUMP_RE = re.compile(r"\breturn\s+[a-zA-Z_]\w*\.(?:model_dump\(\)|__dict__)\b")


def _line_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def iter_source_files(repo_root: Path, extensions: frozenset[str]) -> list[Path]:
    """Walk repo_root yielding regular files matching extensions while skipping vendor/build dirs."""
    matched: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for filename in filenames:
            path = Path(dirpath) / filename
            if path.is_symlink():
                continue
            rel_path = path.relative_to(repo_root)
            if is_test_fixture_path(rel_path):
                continue
            if path.suffix.lower() in extensions or filename.startswith(".env"):
                try:
                    if path.stat().st_size <= _MAX_SOURCE_BYTES:
                        matched.append(path)
                except OSError:
                    continue
    return matched


def _make_finding(
    *,
    repo_root: Path,
    file_path: Path,
    start_line: int,
    end_line: int,
    title: str,
    category: str,
    cwe: str,
    severity: Severity,
    message: str,
    remediation: str,
    fix_prompt: str,
) -> Finding:
    rel_path = file_path.relative_to(repo_root).as_posix()
    snippet = extract_code_snippet(file_path, start_line, end_line)
    evidence = f"{message}\n{snippet}" if snippet else message
    return Finding(
        title=title,
        category=category,
        cwe=cwe,
        severity=severity,
        source_file=rel_path,
        line_range=LineRange(start=start_line, end=max(start_line, end_line)),
        evidence=evidence,
        remediation_strategy=remediation,
        fix_prompt=fix_prompt,
    )


def _scan_js_ts_file(repo_root: Path, file_path: Path, content: str) -> list[Finding]:
    findings: list[Finding] = []
    rel_posix = file_path.relative_to(repo_root).as_posix()

    # 1. Next.js App Router route handler missing auth on mutating verbs.
    if rel_posix.endswith(("route.ts", "route.js")):
        for match in _NEXT_MUTATION_EXPORT_RE.finditer(content):
            block = content[match.start() : match.start() + 2500]
            if _NEXT_DB_MUTATION_RE.search(block) and not _NEXT_AUTH_CALL_RE.search(block):
                line = _line_at(content, match.start())
                findings.append(
                    _make_finding(
                        repo_root=repo_root,
                        file_path=file_path,
                        start_line=line,
                        end_line=line + 3,
                        title=f"Missing Route Auth: {match.group(1)}",
                        category="static_analysis",
                        cwe="CWE-306",
                        severity=Severity.HIGH,
                        message=(
                            f"Next.js App Router {match.group(1)} handler mutates database state "
                            "without a visible authentication check."
                        ),
                        remediation=(
                            "Verify the caller's session or JWT at the top of the route handler "
                            "(e.g., auth(), getServerSession(), or supabase.auth.getUser()) before writing."
                        ),
                        fix_prompt=(
                            f"Add an authentication and authorization check at the start of the "
                            f"{match.group(1)} handler in {rel_posix} returning HTTP 401 when unauthenticated."
                        ),
                    )
                )

    # 2. Client Component leaking server-only env vars or server DB SDKs.
    if _USE_CLIENT_RE.search(content):
        for match in _CLIENT_SECRET_ENV_RE.finditer(content):
            line = _line_at(content, match.start())
            findings.append(
                _make_finding(
                    repo_root=repo_root,
                    file_path=file_path,
                    start_line=line,
                    end_line=line,
                    title=f"Client Secret Leak: {match.group(1)}",
                    category="static_analysis",
                    cwe="CWE-200",
                    severity=Severity.CRITICAL,
                    message=(
                        f'Client Component ("use client") references non-public environment variable '
                        f"process.env.{match.group(1)}."
                    ),
                    remediation=(
                        "Keep server-only secrets and server data models strictly in Server Components "
                        "or Route Handlers and pass only sanitized DTO props to Client Components."
                    ),
                    fix_prompt=(
                        f"Remove process.env.{match.group(1)} from the 'use client' file {rel_posix} "
                        "and move the privileged logic into a server Route Handler."
                    ),
                )
            )
        for match in _CLIENT_ADMIN_SDK_RE.finditer(content):
            line = _line_at(content, match.start())
            findings.append(
                _make_finding(
                    repo_root=repo_root,
                    file_path=file_path,
                    start_line=line,
                    end_line=line,
                    title="Client Server-DB Access",
                    category="static_analysis",
                    cwe="CWE-200",
                    severity=Severity.CRITICAL,
                    message=f'Client Component ("use client") accesses server-only DB client ({match.group(0)}).',
                    remediation="Move direct database client calls to Server Components or Route Handlers.",
                    fix_prompt=(
                        f"Refactor {rel_posix} to fetch sanitized data from an authenticated Route Handler "
                        "instead of importing server database clients into a Client Component."
                    ),
                )
            )

    # 3. Unvalidated redirect payload from searchParams.
    param_vars = {m.group(1) for m in _SEARCH_PARAM_REDIRECT_VAR_RE.finditer(content)}
    for match in _NEXT_OPEN_REDIRECT_RE.finditer(content):
        snippet_text = match.group(0)
        uses_param = "searchParams.get" in snippet_text or any(
            re.search(rf"\b{re.escape(var)}\b", snippet_text) for var in param_vars
        )
        if uses_param:
            line = _line_at(content, match.start())
            findings.append(
                _make_finding(
                    repo_root=repo_root,
                    file_path=file_path,
                    start_line=line,
                    end_line=line,
                    title="Unvalidated Redirect",
                    category="static_analysis",
                    cwe="CWE-601",
                    severity=Severity.MEDIUM,
                    message="Unvalidated Next.js redirect uses user-controlled query parameter payload.",
                    remediation="Allow only safe relative paths starting with a single '/' (reject '//' and external hosts).",
                    fix_prompt=(
                        f"Validate the redirect URL in {rel_posix} line {line} so only relative paths "
                        "starting with '/' (and not '//') are accepted, defaulting to '/'."
                    ),
                )
            )

    # 4. Raw SQL template interpolation.
    for match in _TS_RAW_SQL_RE.finditer(content):
        line = _line_at(content, match.start())
        findings.append(
            _make_finding(
                repo_root=repo_root,
                file_path=file_path,
                start_line=line,
                end_line=line,
                title="Raw SQL Interpolation",
                category="static_analysis",
                cwe="CWE-89",
                severity=Severity.CRITICAL,
                message="Raw SQL query constructed with template literal interpolation (SQL injection risk).",
                remediation="Replace unsafe raw SQL interpolation with parameterized queries or ORM query builders.",
                fix_prompt=(
                    f"Refactor the raw SQL call in {rel_posix} line {line} to use parameterized queries "
                    "($queryRaw tagged template or typed ORM filters)."
                ),
            )
        )

    # 5. Express wildcard CORS + credentials.
    for match in _EXPRESS_CORS_RE.finditer(content):
        line = _line_at(content, match.start())
        findings.append(
            _make_finding(
                repo_root=repo_root,
                file_path=file_path,
                start_line=line,
                end_line=line + 2,
                title="Wildcard CORS Origin",
                category="static_analysis",
                cwe="CWE-942",
                severity=Severity.HIGH,
                message="Express CORS allows wildcard/reflected origin with credentials enabled.",
                remediation="Restrict cors() origin to an explicit allowlist of trusted production origins.",
                fix_prompt=(
                    f"Replace wildcard/reflected origin in Express cors() in {rel_posix} line {line} "
                    "with an explicit allowlist from environment variables."
                ),
            )
        )

    return findings


def _scan_python_file(repo_root: Path, file_path: Path, content: str) -> list[Finding]:
    findings: list[Finding] = []
    rel_posix = file_path.relative_to(repo_root).as_posix()

    for match in _PY_RAW_SQL_RE.finditer(content):
        line = _line_at(content, match.start())
        findings.append(
            _make_finding(
                repo_root=repo_root,
                file_path=file_path,
                start_line=line,
                end_line=line,
                title="Raw SQL Interpolation",
                category="static_analysis",
                cwe="CWE-89",
                severity=Severity.CRITICAL,
                message="Raw SQL query constructed via string interpolation inside execute() (SQL injection).",
                remediation="Use parameterized queries with bound placeholders instead of formatting SQL strings.",
                fix_prompt=(
                    f"Refactor the SQL execute() call in {rel_posix} line {line} to pass bound parameters "
                    "instead of f-strings, %, or .format()."
                ),
            )
        )

    for match in _FASTAPI_CORS_RE.finditer(content):
        line = _line_at(content, match.start())
        findings.append(
            _make_finding(
                repo_root=repo_root,
                file_path=file_path,
                start_line=line,
                end_line=line + 3,
                title="Wildcard CORS Origin",
                category="static_analysis",
                cwe="CWE-942",
                severity=Severity.HIGH,
                message='FastAPI CORSMiddleware allows wildcard allow_origins=["*"] with allow_credentials=True.',
                remediation="Use an explicit list of trusted frontend origins when allow_credentials=True is set.",
                fix_prompt=(
                    f'Replace allow_origins=["*"] in {rel_posix} line {line} with an explicit allowlist '
                    "loaded from environment configuration."
                ),
            )
        )

    for match in _PY_MODEL_DUMP_RE.finditer(content):
        line = _line_at(content, match.start())
        findings.append(
            _make_finding(
                repo_root=repo_root,
                file_path=file_path,
                start_line=line,
                end_line=line,
                title="Unhandled Model Dump",
                category="static_analysis",
                cwe="CWE-200",
                severity=Severity.MEDIUM,
                message="Endpoint returns raw unfiltered model_dump() / __dict__ without explicit field filtering.",
                remediation="Define a dedicated public response_model or explicitly exclude sensitive fields.",
                fix_prompt=(
                    f"Define a dedicated public Pydantic response_model for the endpoint in {rel_posix} "
                    f"line {line} instead of returning raw .model_dump() / .__dict__."
                ),
            )
        )

    return findings


def _scan_sql_file(repo_root: Path, file_path: Path, content: str) -> list[Finding]:
    findings: list[Finding] = []
    rel_posix = file_path.relative_to(repo_root).as_posix()
    lower = content.lower()

    for match in _SQL_CREATE_TABLE_RE.finditer(content):
        table_name = match.group(1)
        bare_table = table_name.split(".")[-1].lower()
        rls_pattern = rf"alter\s+table\s+(?:only\s+)?(?:public\.)?{re.escape(bare_table)}\s+enable\s+row\s+level\s+security"
        if not re.search(rls_pattern, lower):
            line = _line_at(content, match.start())
            findings.append(
                _make_finding(
                    repo_root=repo_root,
                    file_path=file_path,
                    start_line=line,
                    end_line=line + 2,
                    title=f"Missing RLS: {bare_table}",
                    category="static_analysis",
                    cwe="CWE-862",
                    severity=Severity.HIGH,
                    message=f"SQL table '{table_name}' created without ENABLE ROW LEVEL SECURITY (RLS).",
                    remediation=(
                        f"Add 'ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;' and explicit "
                        "least-privilege RLS policies scoped to auth.uid()."
                    ),
                    fix_prompt=(
                        f"Enable Row Level Security for table {table_name} in {rel_posix} line {line} "
                        "and add explicit SELECT/INSERT/UPDATE/DELETE policies scoped to auth.uid() = user_id."
                    ),
                )
            )

    for match in _SQL_PUBLIC_WRITE_POLICY_RE.finditer(content):
        policy_name = match.group(1).strip().strip('"')
        table_name = match.group(2).strip()
        operation = match.group(3).upper()
        line = _line_at(content, match.start())
        findings.append(
            _make_finding(
                repo_root=repo_root,
                file_path=file_path,
                start_line=line,
                end_line=line + 2,
                title=f"Public Write RLS: {table_name.split('.')[-1]}",
                category="static_analysis",
                cwe="CWE-732",
                severity=Severity.CRITICAL,
                message=(
                    f"Permissive Supabase RLS write policy '{policy_name}' on {table_name} "
                    f"allows unrestricted {operation} via USING/WITH CHECK (true)."
                ),
                remediation="Replace '(true)' predicates on write policies with ownership checks (auth.uid() = user_id).",
                fix_prompt=(
                    f"Tighten RLS policy '{policy_name}' on {table_name} in {rel_posix} line {line} "
                    "to require TO authenticated and auth.uid() = user_id instead of (true)."
                ),
            )
        )

    return findings


def run_fallback_static_rules(repo_root: Path) -> list[Finding]:
    """Run built-in static rules across JS/TS, Python, and SQL files in repo_root."""
    findings: list[Finding] = []
    files = iter_source_files(repo_root, frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".sql"}))

    for file_path in files:
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        suffix = file_path.suffix.lower()
        if suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs"}:
            findings.extend(_scan_js_ts_file(repo_root, file_path, content))
        elif suffix == ".py":
            findings.extend(_scan_python_file(repo_root, file_path, content))
        elif suffix == ".sql":
            findings.extend(_scan_sql_file(repo_root, file_path, content))

    return findings
