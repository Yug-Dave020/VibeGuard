"""Unit tests for Mode B repository/ZIP sandbox ingestion and guaranteed cleanup."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest
from scanner_static.ingest import (
    IngestionError,
    extract_zip_safely,
    isolated_workspace,
    validate_github_repo_url,
)


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://github.com/org/repo",
        "https://gitlab.com/org/repo",
        "https://user:pass@github.com/org/repo",
        "https://github.com/org/repo?ref=main",
        "https://github.com/org",
        "--upload-pack=sh",
        "file:///etc/passwd",
    ],
)
def test_validate_github_repo_url_rejects_invalid_inputs(bad_url: str) -> None:
    with pytest.raises(IngestionError):
        validate_github_repo_url(bad_url)


def test_validate_github_repo_url_normalizes_valid_github_repo() -> None:
    assert validate_github_repo_url("https://github.com/vercel/next.js") == "https://github.com/vercel/next.js.git"
    assert validate_github_repo_url("https://github.com/tiangolo/fastapi.git") == "https://github.com/tiangolo/fastapi.git"


def test_extract_zip_blocks_zip_slip_traversal(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../escape.txt", "pwned")

    with pytest.raises(IngestionError, match="path traversal"):
        extract_zip_safely(buf.getvalue(), tmp_path)


def test_extract_zip_blocks_symlinks(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo("link_to_etc")
        info.external_attr = (0o120777 << 16)
        zf.writestr(info, "/etc/passwd")

    with pytest.raises(IngestionError, match="symbolic link"):
        extract_zip_safely(buf.getvalue(), tmp_path)


@pytest.mark.asyncio
async def test_isolated_workspace_guarantees_cleanup_on_exception() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("demo/index.ts", "export const ok = true;\n")

    captured_dir: Path | None = None
    with pytest.raises(RuntimeError, match="boom"):
        async with isolated_workspace("cleanup-test", archive_bytes=buf.getvalue()) as workspace:
            captured_dir = workspace
            assert (workspace / "index.ts").is_file()
            raise RuntimeError("boom")

    assert captured_dir is not None
    assert not captured_dir.exists()
    assert not captured_dir.parent.exists()
