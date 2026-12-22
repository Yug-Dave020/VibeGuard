"""SSRF guard module placeholder for outbound URL validation.

Implemented in the scanning phase to block private/link-local/metadata IP ranges
before fetching user-submitted web applications or repositories.
"""

from __future__ import annotations


def validate_target_url(url: str) -> str:
    """Placeholder interface for SSRF validation (not yet implemented)."""
    raise NotImplementedError("SSRF guard validation will be implemented in the scanning phase.")
