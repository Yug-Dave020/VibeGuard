"""Client JS bundle discovery and secret/entropy auditing."""

from __future__ import annotations

import asyncio
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx
from scanner_static.secrets import scan_text_for_secrets
from security.ssrf import (
    DNSResolver,
    SSRFBlockedError,
    default_dns_resolver,
    ssrf_safe_get,
)

from shared.schemas.finding import Finding

_NEXT_STATIC_JS_RE = re.compile(r"""["']((?:https?://[^"'\\]+)?/_next/static/[^"'\\]+\.js(?:\?[^"'\\]*)?)["']""")
_IGNORED_THIRD_PARTY_HOSTS = (
    "googletagmanager.com",
    "google-analytics.com",
    "connect.facebook.net",
    "static.hotjar.com",
    "cdn.segment.com",
)


class _ScriptExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag.lower() == "script" and attr_map.get("src"):
            self.urls.append(attr_map["src"])
        elif tag.lower() == "link":
            rel = attr_map.get("rel", "").lower()
            href = attr_map.get("href", "")
            as_attr = attr_map.get("as", "").lower()
            if href and (rel == "modulepreload" or (rel == "preload" and as_attr == "script")):
                self.urls.append(href)


def discover_js_bundle_urls(html: str, base_url: str, max_bundles: int = 15) -> list[str]:
    """Extract and prioritize linked JS chunks (especially _next/static/*) from HTML."""
    parser = _ScriptExtractor()
    parser.feed(html)

    candidates = list(parser.urls)
    candidates.extend(match.group(1) for match in _NEXT_STATIC_JS_RE.finditer(html))

    base_host = (urlparse(base_url).hostname or "").lower()
    prioritized: list[tuple[int, str]] = []
    seen: set[str] = set()

    for raw_ref in candidates:
        resolved = urljoin(base_url, raw_ref.strip())
        parsed = urlparse(resolved)
        if parsed.scheme not in ("http", "https"):
            continue
        host = (parsed.hostname or "").lower()
        if any(host == ignored or host.endswith(f".{ignored}") for ignored in _IGNORED_THIRD_PARTY_HOSTS):
            continue
        if not parsed.path.lower().endswith(".js") and "_next/static" not in parsed.path:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)

        # Prioritize Next.js / app chunks and same-origin scripts ahead of external CDNs.
        if "_next/static" in parsed.path:
            priority = 0
        elif host == base_host:
            priority = 1
        else:
            priority = 2
        prioritized.append((priority, resolved))

    prioritized.sort(key=lambda item: item[0])
    return [url for _, url in prioritized[:max_bundles]]


async def scrape_and_scan_js_bundles(
    client: httpx.AsyncClient,
    html: str,
    base_url: str,
    *,
    max_bundles: int = 15,
    max_bundle_bytes: int = 1_500_000,
    concurrency: int = 5,
    resolver: DNSResolver = default_dns_resolver,
) -> tuple[list[Finding], int]:
    """Download discovered JS bundles through SSRF-safe GET and run secret + entropy checks."""
    bundle_urls = discover_js_bundle_urls(html, base_url, max_bundles=max_bundles)
    semaphore = asyncio.Semaphore(concurrency)

    async def _fetch_and_scan(bundle_url: str) -> list[Finding]:
        async with semaphore:
            try:
                resp = await ssrf_safe_get(
                    client,
                    bundle_url,
                    max_bytes=max_bundle_bytes,
                    resolver=resolver,
                )
            except (SSRFBlockedError, httpx.HTTPError):
                return []

            if resp.status_code != 200 or not resp.content:
                return []
            return scan_text_for_secrets(resp.text, source_file=bundle_url)

    # Also scan inline <script> blocks present directly in the HTML document.
    inline_findings = scan_text_for_secrets(html, source_file=f"{base_url} (inline HTML)")
    bundle_results = await asyncio.gather(*(_fetch_and_scan(u) for u in bundle_urls))

    findings: list[Finding] = list(inline_findings)
    for result in bundle_results:
        findings.extend(result)

    return findings, len(bundle_urls)
