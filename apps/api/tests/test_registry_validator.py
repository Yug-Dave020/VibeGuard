"""Unit tests for npm and PyPI slopsquatting, typosquatting, zero-day, and provenance checks."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from scanner_static.registry import validate_repo_dependencies

from shared.schemas.finding import Severity


@pytest.mark.asyncio
async def test_registry_validator_flags_hallucinated_typosquat_zeroday_and_unverified(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 12, 24, 0, 0, tzinfo=UTC)
    two_days_ago = (now - timedelta(days=2)).isoformat()
    two_years_ago = (now - timedelta(days=730)).isoformat()

    (tmp_path / "package.json").write_text(
        '{\n'
        '  "dependencies": {\n'
        '    "react-super-hallucinated-ai": "^1.0.0",\n'
        '    "axois": "^0.1.0",\n'
        '    "fresh-npm-pkg": "^0.0.1",\n'
        '    "react": "^18.3.1"\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text(
        "fastapi>=0.111.0\n"
        "reqeusts==2.31.0\n"
        "llm-phantom-auth==0.1.0\n"
        "brand-new-py==0.0.1\n",
        encoding="utf-8",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/react-super-hallucinated-ai"):
            return httpx.Response(404)
        if url.endswith("/axois"):
            return httpx.Response(
                200,
                json={
                    "time": {"created": two_years_ago},
                    "maintainers": [{"name": "anon"}],
                    "repository": {"url": "https://github.com/x/y"},
                    "versions": {"0.1.0": {}},
                },
            )
        if url.endswith("/fresh-npm-pkg"):
            return httpx.Response(
                200,
                json={
                    "time": {"created": two_days_ago},
                    "maintainers": [],
                    "versions": {"0.0.1": {}},
                },
            )
        if url.endswith("/react"):
            return httpx.Response(
                200,
                json={
                    "time": {"created": two_years_ago},
                    "maintainers": [{"name": "fb"}],
                    "repository": {"url": "https://github.com/facebook/react"},
                    "versions": {"18.3.1": {}},
                },
            )
        if "/pypi/fastapi/json" in url:
            return httpx.Response(
                200,
                json={
                    "info": {"author": "Sebastián Ramírez", "home_page": "https://fastapi.tiangolo.com"},
                    "releases": {"0.111.0": [{"upload_time_iso_8601": two_years_ago}]},
                },
            )
        if "/pypi/reqeusts/json" in url:
            return httpx.Response(
                200,
                json={
                    "info": {"author": "typo", "home_page": "https://example.com"},
                    "releases": {"2.31.0": [{"upload_time_iso_8601": two_years_ago}]},
                },
            )
        if "/pypi/llm-phantom-auth/json" in url:
            return httpx.Response(404)
        if "/pypi/brand-new-py/json" in url:
            return httpx.Response(
                200,
                json={
                    "info": {"author": "", "project_urls": {}},
                    "releases": {"0.0.1": [{"upload_time_iso_8601": two_days_ago}]},
                },
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        findings, dep_count = await validate_repo_dependencies(tmp_path, http_client=client, now=now)

    assert dep_count == 8
    evidences = "\n".join(f.evidence for f in findings)
    assert "Hallucinated npm package 'react-super-hallucinated-ai'" in evidences
    assert "Potential npm typosquatting package 'axois'" in evidences
    assert "Zero-day npm dependency 'fresh-npm-pkg'" in evidences
    assert "Unverified npm maintainer/provenance for 'fresh-npm-pkg'" in evidences
    assert "Potential PyPI typosquatting package 'reqeusts'" in evidences
    assert "Hallucinated PyPI package 'llm-phantom-auth'" in evidences
    assert "Zero-day PyPI dependency 'brand-new-py'" in evidences
    assert "Unverified PyPI maintainer metadata for 'brand-new-py'" in evidences
    assert all(f.category == "supply_chain" for f in findings)
    assert any(f.severity == Severity.HIGH for f in findings)
    # Legitimate react & fastapi must not be flagged.
    assert "'react'" not in evidences
    assert "'fastapi'" not in evidences
