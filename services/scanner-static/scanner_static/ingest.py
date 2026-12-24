"""Read-only ephemeral repository & ZIP ingestion sandbox with guaranteed cleanup.

Hard security guard: never executes repository code, git hooks, build scripts,
or package installers (npm, pip, poetry, yarn, bun).
"""

from __future__ import annotations

import asyncio
import io
import os
import re
import shutil
import stat
import tempfile
import zipfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

_GITHUB_PATH_RE = re.compile(r"^/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})(?:\.git)?/?$")
_ZIP_SYMLINK_MODE = 0o120000

MAX_ARCHIVE_BYTES = 25 * 1024 * 1024  # 25 MB compressed upload limit
MAX_EXTRACTED_BYTES = 100 * 1024 * 1024  # 100 MB uncompressed extraction limit
MAX_EXTRACTED_FILES = 4000
CLONE_TIMEOUT_SECONDS = 45.0


class IngestionError(ValueError):
    """Raised when a repository URL or ZIP archive fails safety or ingestion checks."""


def validate_github_repo_url(raw_url: str) -> str:
    """Validate and normalize a public GitHub repository HTTPS URL."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise IngestionError("Repository URL must not be empty.")
    if cleaned.startswith("-"):
        raise IngestionError("Invalid repository URL.")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https":
        raise IngestionError("Only public https://github.com/<owner>/<repo> URLs are supported.")
    if parsed.username or parsed.password:
        raise IngestionError("Credentials embedded in repository URLs are not permitted.")
    if (parsed.hostname or "").lower() != "github.com":
        raise IngestionError("Only public github.com repositories are supported in Mode B.")
    if parsed.port not in (None, 443):
        raise IngestionError("Non-standard ports are not permitted for GitHub repository URLs.")
    if parsed.query or parsed.fragment:
        raise IngestionError("Query parameters and fragments are not permitted in repository URLs.")

    match = _GITHUB_PATH_RE.match(parsed.path)
    if not match:
        raise IngestionError("Repository URL must follow https://github.com/<owner>/<repo>.")

    owner = match.group(1)
    repo = match.group(2).removesuffix(".git")
    if not repo or owner in (".", "..") or repo in (".", ".."):
        raise IngestionError("Invalid GitHub owner or repository name.")

    return f"https://github.com/{owner}/{repo}.git"


def _workspace_base_dir() -> Path:
    # Use /tmp/vibeguard on POSIX (Docker/Linux) and OS temp/vibeguard on Windows.
    if os.name == "posix":
        return Path("/tmp/vibeguard")
    return Path(tempfile.gettempdir()) / "vibeguard"


def _set_tree_readonly(root: Path) -> None:
    """Strip write and execute permissions from extracted files so nothing can mutate or run."""
    for dirpath, _, filenames in os.walk(root, topdown=False):
        for name in filenames:
            file_path = Path(dirpath) / name
            try:
                os.chmod(file_path, stat.S_IREAD | (0o444 if os.name == "posix" else 0))
            except OSError:
                pass
        if os.name == "posix":
            try:
                os.chmod(dirpath, 0o555)
            except OSError:
                pass


def _handle_remove_readonly(func: object, path: str, _exc: object) -> None:
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD | (0o700 if os.path.isdir(path) else 0o600))
    except OSError:
        pass
    if callable(func):
        func(path)


def _force_remove_tree(root: Path) -> None:
    """Restore write bits recursively so read-only ephemeral directories always clean up."""
    if not root.exists():
        return
    for dirpath, _, filenames in os.walk(root):
        try:
            os.chmod(dirpath, stat.S_IWRITE | stat.S_IREAD | (0o700 if os.name == "posix" else 0))
        except OSError:
            pass
        for name in filenames:
            try:
                os.chmod(
                    Path(dirpath) / name,
                    stat.S_IWRITE | stat.S_IREAD | (0o600 if os.name == "posix" else 0),
                )
            except OSError:
                pass
    shutil.rmtree(root, onerror=_handle_remove_readonly)


def extract_zip_safely(archive_bytes: bytes, dest_dir: Path) -> Path:
    """Extract a ZIP archive with strict Zip-Slip, symlink, and zip-bomb protections."""
    if not archive_bytes:
        raise IngestionError("Uploaded archive is empty.")
    if len(archive_bytes) > MAX_ARCHIVE_BYTES:
        raise IngestionError(f"Archive exceeds maximum upload limit of {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB.")

    try:
        zf = zipfile.ZipFile(io.BytesIO(archive_bytes))
    except zipfile.BadZipFile as exc:
        raise IngestionError("Uploaded file is not a valid .zip archive.") from exc

    dest_resolved = dest_dir.resolve()
    total_bytes = 0
    file_count = 0

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_EXTRACTED_FILES:
            raise IngestionError(f"Archive contains too many entries (limit: {MAX_EXTRACTED_FILES}).")

        for info in infos:
            normalized_name = info.filename.replace("\\", "/")
            if not normalized_name or normalized_name.endswith("/"):
                continue

            # Reject symlinks inside ZIP archives to prevent directory escape.
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == _ZIP_SYMLINK_MODE:
                raise IngestionError(f"Archive contains forbidden symbolic link: {info.filename}")

            if normalized_name.startswith("/") or re.match(r"^[A-Za-z]:", normalized_name):
                raise IngestionError(f"Archive contains forbidden absolute path: {info.filename}")

            target_path = (dest_resolved / normalized_name).resolve()
            try:
                target_path.relative_to(dest_resolved)
            except ValueError as exc:
                raise IngestionError(f"Archive contains path traversal entry: {info.filename}") from exc

            file_count += 1
            if file_count > MAX_EXTRACTED_FILES:
                raise IngestionError(f"Archive exceeds maximum file limit ({MAX_EXTRACTED_FILES}).")

            target_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target_path.open("wb") as dst:
                while True:
                    chunk = src.read(65_536)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > MAX_EXTRACTED_BYTES:
                        raise IngestionError(
                            f"Archive exceeds maximum uncompressed size of {MAX_EXTRACTED_BYTES // (1024 * 1024)} MB."
                        )
                    dst.write(chunk)

    return _unwrap_single_root_dir(dest_resolved)


def _unwrap_single_root_dir(dest_dir: Path) -> Path:
    entries = [p for p in dest_dir.iterdir() if p.name != "__MACOSX"]
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return dest_dir


async def clone_github_repo(repo_url: str, dest_dir: Path) -> Path:
    """Shallow-clone a public GitHub repository with hooks, symlinks, and filters disabled."""
    normalized_url = validate_github_repo_url(repo_url)
    dest_dir.mkdir(parents=True, exist_ok=True)

    # Hardened git invocation: disables hooks, symlinks, LFS filters, and file:// protocol.
    cmd = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.symlinks=false",
        "-c",
        "filter.lfs.smudge=",
        "-c",
        "filter.lfs.process=",
        "-c",
        "protocol.file.allow=never",
        "clone",
        "--depth",
        "1",
        "--single-branch",
        "--no-tags",
        "--",
        normalized_url,
        str(dest_dir),
    ]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env={
                **os.environ,
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_ASKPASS": "echo",
            },
        )
    except FileNotFoundError as exc:
        raise IngestionError("git executable is not installed on the scanner worker.") from exc

    try:
        _, stderr = await asyncio.wait_for(proc.communicate(), timeout=CLONE_TIMEOUT_SECONDS)
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise IngestionError("Repository clone timed out after 45 seconds.") from exc

    if proc.returncode != 0:
        err_text = stderr.decode("utf-8", errors="replace").strip().splitlines()
        reason = err_text[-1] if err_text else "Repository could not be cloned."
        raise IngestionError(f"Failed to clone public repository: {reason}")

    # Strip .git metadata so static scanners only analyze repository source files.
    git_dir = dest_dir / ".git"
    if git_dir.exists():
        _force_remove_tree(git_dir)

    total_size = 0
    for dirpath, _, filenames in os.walk(dest_dir):
        for name in filenames:
            fpath = Path(dirpath) / name
            if fpath.is_symlink():
                fpath.unlink(missing_ok=True)
                continue
            total_size += fpath.stat().st_size
            if total_size > MAX_EXTRACTED_BYTES:
                raise IngestionError(
                    f"Repository exceeds maximum static analysis size of {MAX_EXTRACTED_BYTES // (1024 * 1024)} MB."
                )

    return dest_dir


@asynccontextmanager
async def isolated_workspace(
    scan_id: str,
    *,
    repo_url: str | None = None,
    archive_bytes: bytes | None = None,
) -> AsyncIterator[Path]:
    """Ingest a GitHub repo or ZIP into a read-only ephemeral directory and guarantee cleanup."""
    if bool(repo_url) == bool(archive_bytes):
        raise IngestionError("Provide exactly one of repo_url or archive_bytes.")

    safe_id = re.sub(r"[^A-Za-z0-9_-]", "", scan_id)[:64] or "scan"
    base_dir = _workspace_base_dir()
    base_dir.mkdir(parents=True, exist_ok=True)
    workspace_root = Path(tempfile.mkdtemp(prefix=f"{safe_id}-", dir=base_dir))

    try:
        source_dir = workspace_root / "src"
        if repo_url is not None:
            scan_root = await clone_github_repo(repo_url, source_dir)
        else:
            assert archive_bytes is not None
            source_dir.mkdir(parents=True, exist_ok=True)
            scan_root = extract_zip_safely(archive_bytes, source_dir)

        _set_tree_readonly(scan_root)
        yield scan_root
    finally:
        _force_remove_tree(workspace_root)
