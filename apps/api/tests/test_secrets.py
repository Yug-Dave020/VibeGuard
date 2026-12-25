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
    assert any(f.severity == Severity.CRITICAL and "Hardcoded Stripe Live Key" in f.evidence for f in findings)
    assert any(f.severity == Severity.CRITICAL and "Hardcoded OpenAI API Key" in f.evidence for f in findings)
    assert any(f.severity == Severity.CRITICAL and "Supabase service_role Key" in f.evidence for f in findings)
    assert any(f.severity == Severity.MEDIUM and "Firebase API Key" in f.evidence for f in findings)

    # Raw secrets must never appear unredacted in evidence.
    assert stripe_key not in evidences
    assert openai_key not in evidences
    assert service_role_jwt not in evidences
    assert redact_secret(stripe_key) in evidences


def test_ignores_empty_declarations_env_lookups_placeholders_and_plain_urls() -> None:
    safe_source = (
        "let supabaseUrl = '';\n"
        "let supabaseServiceKey = '';\n"
        "if (line.startsWith('SUPABASE_SERVICE_ROLE_KEY=')) supabaseServiceKey = line.split('=')[1];\n"
        'const apiUrl = "https://xyzproject.supabase.co";\n'
        'const secret_key = "";\n'
        "const jwtSecret = ``;\n"
        "const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY || '';\n"
        "const token = import.meta.env.VITE_API_KEY;\n"
        'const pyKey = os.getenv("OPENAI_API_KEY", "");\n'
        'const api_secret = "your_api_secret_placeholder_value";\n'
        'const signing_key = "<YOUR_SIGNING_KEY_HERE>";\n'
        'const private_key = "****************************";\n'
        'const k = "sk-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";\n'
    )

    assert shannon_entropy("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == 0.0
    assert scan_text_for_secrets(safe_source, source_file="lib/supabase.ts") == []


def test_detects_high_entropy_generic_secret_and_aws_github_and_credential_url() -> None:
    high_entropy_val = "vG8kL2pQ9rS4tU7wX1zA6bC3dE5fH0jM"
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"[:12] + "9X7K"
    gh_token = "ghp_" + "aB3dE6fG9hI2jK5lM8nO1pQ4rS7tU0vW3xY6"
    source = "\n".join(
        [
            f'const supabaseServiceKey = "{high_entropy_val}";',
            f'const aws = "{aws_key}";',
            f'const gh = "{gh_token}";',
            'const dbUrl = "postgres://prodadmin:K9x!pQ4mZ8vR2nL@db.prod-host.net:5432/app";',
        ]
    )

    findings = scan_text_for_secrets(source, source_file="src/config.ts")
    evidences = "\n".join(f.evidence for f in findings)
    assert any(f.severity == Severity.HIGH and "High-Entropy Secret Assigned" in f.evidence for f in findings)
    assert any(f.severity == Severity.CRITICAL and "Hardcoded AWS Access Key" in f.evidence for f in findings)
    assert any(f.severity == Severity.CRITICAL and "Hardcoded GitHub Access Token" in f.evidence for f in findings)
    assert any(f.severity == Severity.HIGH and "URL with Embedded Credentials" in f.evidence for f in findings)
    assert high_entropy_val not in evidences


def test_skips_test_fixture_paths_by_default() -> None:
    stripe_key = "sk_live_" + "51Nx9kLmQ7pRtW2vXy8zAbCdEfGhIjKlMnOpQrStUvWxYz"
    sample = f'const stripeKey = "{stripe_key}";\n'

    for fixture_path in (
        "tests/test_secrets.py",
        "apps/api/tests/test_static_scanner.py",
        "test_payments.py",
        "src/lib/auth.test.ts",
        "src/components/checkout.spec.tsx",
    ):
        assert scan_text_for_secrets(sample, source_file=fixture_path) == []

    # Production paths and live URL JS bundles must still be scanned.
    assert len(scan_text_for_secrets(sample, source_file="src/lib/payments.ts")) == 1
    assert len(scan_text_for_secrets(sample, source_file="https://app.example.com/tests/chunk.js")) == 1
