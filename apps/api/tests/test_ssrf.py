"""Unit tests for strict SSRF mitigation guard."""

from __future__ import annotations

import httpx
import pytest
from security.ssrf import SSRFBlockedError, ssrf_safe_get, validate_and_resolve_url


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "blocked_url,resolved_ips",
    [
        ("http://127.0.0.1/admin", ["127.0.0.1"]),
        ("http://10.0.0.5/internal", ["10.0.0.5"]),
        ("http://172.16.10.20/metrics", ["172.16.10.20"]),
        ("http://192.168.1.1/", ["192.168.1.1"]),
        ("http://169.254.169.254/latest/meta-data/", ["169.254.169.254"]),
        ("http://169.254.10.5/", ["169.254.10.5"]),
        ("http://[::1]/", ["::1"]),
        ("http://[::ffff:127.0.0.1]/", ["::ffff:127.0.0.1"]),
        ("http://localhost:8000/health", ["127.0.0.1"]),
        ("https://rebind.example.com/", ["93.184.216.34", "169.254.169.254"]),
        ("https://private-dns.example.com/", ["10.12.34.56"]),
        ("file:///etc/passwd", []),
        ("ftp://example.com/file", ["93.184.216.34"]),
        ("https://user:pass@example.com/", ["93.184.216.34"]),
    ],
)
async def test_ssrf_blocks_disallowed_targets(blocked_url: str, resolved_ips: list[str]) -> None:
    async def fake_resolver(hostname: str, port: int) -> list[str]:
        _ = (hostname, port)
        return resolved_ips

    with pytest.raises(SSRFBlockedError):
        await validate_and_resolve_url(blocked_url, resolver=fake_resolver)


@pytest.mark.asyncio
async def test_ssrf_allows_public_global_ip() -> None:
    async def fake_resolver(hostname: str, port: int) -> list[str]:
        assert hostname == "example.com"
        assert port == 443
        return ["93.184.216.34"]

    resolved = await validate_and_resolve_url("https://example.com/app", resolver=fake_resolver)
    assert resolved.hostname == "example.com"
    assert resolved.resolved_ips == ("93.184.216.34",)


@pytest.mark.asyncio
async def test_ssrf_safe_get_blocks_redirect_to_metadata() -> None:
    async def fake_resolver(hostname: str, port: int) -> list[str]:
        _ = port
        if hostname == "safe.example.com":
            return ["93.184.216.34"]
        return ["169.254.169.254"]

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://safe.example.com/":
            return httpx.Response(
                302,
                headers={"location": "http://169.254.169.254/latest/meta-data/"},
            )
        return httpx.Response(200, text="should never be fetched")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(SSRFBlockedError):
            await ssrf_safe_get(client, "https://safe.example.com/", resolver=fake_resolver)
