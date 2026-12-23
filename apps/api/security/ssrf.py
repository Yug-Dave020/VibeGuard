"""Strict SSRF mitigation guard with pre-flight DNS resolution and redirect re-validation."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

import httpx

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
DNSResolver = Callable[[str, int], Awaitable[list[str]]]

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
    }
)

BLOCKED_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)


class SSRFBlockedError(ValueError):
    """Raised when a target URL resolves to a blocked address or violates URL safety rules."""


@dataclass(frozen=True)
class ResolvedTarget:
    url: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...]


@dataclass(frozen=True)
class SafeHTTPResponse:
    url: str
    status_code: int
    headers: httpx.Headers
    content: bytes
    truncated: bool = False

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")


def is_ip_blocked(ip: IPAddress) -> bool:
    """Return True if an IP falls in any loopback, private, link-local, metadata, or non-global range."""
    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) so IPv4 CIDR rules cannot be bypassed.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if any(ip in network for network in BLOCKED_NETWORKS):
        return True

    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


async def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve all A/AAAA addresses for hostname without blocking the event loop."""
    try:
        addrinfo = await asyncio.to_thread(
            socket.getaddrinfo,
            hostname,
            port,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"DNS resolution failed for host '{hostname}'.") from exc

    ips: list[str] = []
    seen: set[str] = set()
    for _, _, _, _, sockaddr in addrinfo:
        ip_str = str(sockaddr[0])
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    return ips


def _normalize_and_validate_syntax(raw_url: str) -> tuple[str, str, int]:
    cleaned = raw_url.strip()
    if not cleaned:
        raise SSRFBlockedError("Target URL must not be empty.")

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFBlockedError(f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are allowed.")

    if parsed.username or parsed.password:
        raise SSRFBlockedError("Credentials embedded in target URLs are not permitted.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError("Target URL is missing a valid hostname.")

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith((".localhost", ".local", ".internal")):
        raise SSRFBlockedError(f"Target hostname '{hostname}' is blocked by SSRF policy.")

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFBlockedError("Target URL contains an invalid port.") from exc

    if not (1 <= port <= 65535):
        raise SSRFBlockedError("Target URL port is out of valid range.")

    return cleaned, hostname, port


async def validate_and_resolve_url(
    raw_url: str,
    resolver: DNSResolver = default_dns_resolver,
) -> ResolvedTarget:
    """Validate URL syntax, resolve DNS, and reject any non-global or blocked IP address."""
    normalized_url, hostname, port = _normalize_and_validate_syntax(raw_url)

    # Reject literal IPs directly before DNS lookup to catch numeric/hex/IPv6 bypass tricks.
    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if is_ip_blocked(literal_ip):
            raise SSRFBlockedError(f"Blocked IP address '{literal_ip}' (loopback, private, link-local, or metadata).")
        return ResolvedTarget(url=normalized_url, hostname=hostname, port=port, resolved_ips=(str(literal_ip),))

    resolved_ips = await resolver(hostname, port)
    if not resolved_ips:
        raise SSRFBlockedError(f"No IP addresses resolved for host '{hostname}'.")

    for ip_str in resolved_ips:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise SSRFBlockedError(f"Invalid IP returned by DNS for '{hostname}': {ip_str}") from exc
        if is_ip_blocked(ip_obj):
            raise SSRFBlockedError(
                f"Host '{hostname}' resolved to blocked IP '{ip_obj}' (loopback, private, link-local, or metadata)."
            )

    return ResolvedTarget(
        url=normalized_url,
        hostname=hostname,
        port=port,
        resolved_ips=tuple(resolved_ips),
    )


async def ssrf_safe_get(
    client: httpx.AsyncClient,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    max_redirects: int = 5,
    max_bytes: int = 2_000_000,
    resolver: DNSResolver = default_dns_resolver,
) -> SafeHTTPResponse:
    """Perform a read-only GET while validating the initial target and every redirect hop against SSRF."""
    current_url = url
    for _ in range(max_redirects + 1):
        await validate_and_resolve_url(current_url, resolver=resolver)

        async with client.stream(
            "GET",
            current_url,
            headers=headers,
            follow_redirects=False,
        ) as response:
            if response.is_redirect and "location" in response.headers:
                current_url = urljoin(str(response.url), response.headers["location"])
                continue

            chunks: list[bytes] = []
            total = 0
            truncated = False
            async for chunk in response.aiter_bytes():
                remaining = max_bytes - total
                if remaining <= 0:
                    truncated = True
                    break
                if len(chunk) > remaining:
                    chunks.append(chunk[:remaining])
                    total += remaining
                    truncated = True
                    break
                chunks.append(chunk)
                total += len(chunk)

            return SafeHTTPResponse(
                url=str(response.url),
                status_code=response.status_code,
                headers=response.headers,
                content=b"".join(chunks),
                truncated=truncated,
            )

    raise SSRFBlockedError(f"Exceeded maximum redirect limit ({max_redirects}).")
