"""Unit tests for regex and Shannon-entropy secret detection."""

from __future__ import annotations

import base64
import json

from scanner_static.secrets import redact_secret, scan_text_for_secrets, shannon_entropy

from shared.schemas.finding import Severity


def _make_jwt(payload: dict[str, object], signature: str) -> str:
    header_b64 = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return f"{header_b64}.{payload_b64}.{signature}"


def test_detects_stripe_openai_firebase_and_supabase_service_role_and_redacts() -> None:
    stripe_key = "sk_live_" + "51Nx9kLmQ7pRtW2vXy8zAbCdEfGhIjKlMnOpQrStUvWxYz"
    openai_key = "sk-proj-" + "aB3dE6fG9hI2jK5lM8nO1pQ4rS7tU0vW3xY6zA9bC2dE"
    firebase_key = "AIza" + "SyB7kL9mN2pQ4rS6tU8vW0xY3zA5bC7dE9f"
    service_role_jwt = _make_jwt(
        {"iss": "supabase", "role": "service_role", "ref": "demo"},
        "k9LmN2pQ4rS6tU8vW0xY3zA5bC7dE9fG1hIjK3lM5nO",
    )
    anon_jwt = _make_jwt(
        {"iss": "supabase", "role": "anon", "ref": "demo"},
        "pQ4rS6tU8vW0xY3zA5bC7dE9fG1hIjK3lM5nO7pQ9rS",
    )

    bundle = "\n".join(
        [
            f'const stripeKey = "{stripe_key}";',
            f'const openAiKey = "{openai_key}";',
            f'const firebaseApiKey = "{firebase_key}";',
            f'const serviceRole = "{service_role_jwt}";',
            f'const publicAnon = "{anon_jwt}";',
        ]
    )

    findings = scan_text_for_secrets(bundle, source_file="https://app.example.com/_next/static/chunks/main.js")
    evidences = "\n".join(f.evidence for f in findings)

    assert len(findings) == 4
    assert any(f.severity == Severity.CRITICAL and "Stripe Live Secret Key" in f.evidence for f in findings)
    assert any(f.severity == Severity.CRITICAL and "OpenAI API Key" in f.evidence for f in findings)
    assert any(f.severity == Severity.CRITICAL and "Supabase service_role Key" in f.evidence for f in findings)
    assert any(f.severity == Severity.MEDIUM and "Firebase API Key" in f.evidence for f in findings)

    # Raw secrets must never appear unredacted in evidence.
    assert stripe_key not in evidences
    assert openai_key not in evidences
    assert service_role_jwt not in evidences
    assert redact_secret(stripe_key) in evidences


def test_ignores_low_entropy_placeholder_keys() -> None:
    bundle = 'const k = "sk-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";'
    assert shannon_entropy("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == 0.0
    assert scan_text_for_secrets(bundle, source_file="bundle.js") == []
