"""Remediation enrichment generating step-by-step Attack Scenarios and coding-agent Fix Prompts."""

from __future__ import annotations

from shared.schemas.finding import Finding


def _line_span_label(finding: Finding) -> str:
    if finding.source_file.startswith(("http://", "https://")):
        return finding.source_file
    if finding.line_range.end > finding.line_range.start:
        return f"{finding.source_file} (lines {finding.line_range.start}-{finding.line_range.end})"
    return f"{finding.source_file} (line {finding.line_range.start})"


def generate_attack_scenario(finding: Finding) -> str:
    """Return a plain-English, step-by-step attack walkthrough for any verified finding."""
    if finding.attack_scenario.strip():
        return finding.attack_scenario.strip()

    loc = _line_span_label(finding)
    cwe = (finding.cwe or "").upper()
    title_lower = finding.title.lower()
    ev_lower = finding.evidence.lower()

    if cwe == "CWE-639" or "idor" in title_lower:
        return (
            f"1. An attacker signs up for a normal low-privilege account and inspects requests targeting {loc}.\n"
            "2. They substitute another victim's record ID or userId into the request parameters.\n"
            "3. Because ownership is never verified against the authenticated session, the server reads or modifies the victim's data."
        )
    if cwe == "CWE-915" or "mass assignment" in title_lower:
        return (
            f"1. An attacker intercepts a normal profile or record update request handled by {loc}.\n"
            "2. They inject extra privileged JSON fields (such as role='admin', isAdmin=true, or plan='enterprise') into the request body.\n"
            "3. Because the handler passes unvalidated input directly to the ORM, the database persists the unauthorized privilege escalation."
        )
    if cwe in {"CWE-306", "CWE-285"} or "missing route auth" in title_lower:
        return (
            f"1. An unauthenticated attacker sends a direct HTTP mutation request to the handler in {loc}.\n"
            "2. Without an auth/session check at the top of the handler, the request executes with server privileges.\n"
            "3. The attacker creates, modifies, or deletes application state without owning an account."
        )
    if cwe == "CWE-862" or "missing rls" in title_lower:
        return (
            f"1. A visitor extracts the public Supabase URL and anon key shipped in browser JavaScript.\n"
            f"2. Because the table declared in {loc} lacks ENABLE ROW LEVEL SECURITY, they issue direct PostgREST queries against it.\n"
            "3. The database returns or mutates every row across all tenants without enforcing per-user access controls."
        )
    if cwe == "CWE-732" or "public write rls" in title_lower:
        return (
            f"1. An attacker connects to the public Supabase API using the frontend anon key.\n"
            f"2. Because the write policy in {loc} evaluates to (true), any insert/update/delete request passes RLS evaluation.\n"
            "3. The attacker tampers with or wipes records belonging to other users."
        )
    if cwe == "CWE-89" or "raw sql" in title_lower:
        return (
            f"1. An attacker supplies SQL metacharacters in a user-controlled parameter reaching {loc}.\n"
            "2. String interpolation injects attacker syntax directly into the database query.\n"
            "3. The attacker bypasses query filters, dumps sensitive tables, or corrupts production rows."
        )
    if cwe == "CWE-798" or finding.category.lower() == "secret_exposure":
        return (
            f"1. An attacker inspects the repository or browser bundle and extracts the hardcoded credential in {loc}.\n"
            "2. They replay the credential directly against the upstream provider API from an external host.\n"
            "3. The attacker accesses private data, bypasses RLS, or exhausts production billing quotas."
        )
    if cwe == "CWE-1357" or "hallucinated" in title_lower or "typosquatting" in title_lower:
        return (
            f"1. An attacker monitors AI-hallucinated or mistyped package names matching the entry in {loc}.\n"
            "2. They register the unclaimed package name on npm/PyPI containing a malicious postinstall script.\n"
            "3. The next developer or CI build that installs dependencies executes attacker code and exfiltrates secrets."
        )
    if title_lower.startswith("cve:") or "cve-" in ev_lower:
        return (
            f"1. Automated scanners fingerprint the vulnerable dependency version referenced in {loc}.\n"
            "2. An attacker sends a publicly documented exploit payload targeting the disclosed CVE.\n"
            "3. Depending on the flaw, the attacker triggers denial of service, auth bypass, or remote code execution."
        )
    if title_lower.startswith("iac:") or finding.category.lower() == "infrastructure":
        return (
            f"1. An attacker exploits an application-level flaw inside the container or service configured by {loc}.\n"
            "2. Because the runtime lacks least-privilege isolation (e.g. running as root), the attacker gains elevated container permissions.\n"
            "3. The attacker pivots to secrets, mounted volumes, or adjacent cluster services."
        )
    if cwe == "CWE-942" or "cors" in title_lower:
        return (
            f"1. An attacker lures a logged-in user to a malicious webpage.\n"
            f"2. Browser JavaScript on the attacker's origin sends credentialed cross-origin requests allowed by {loc}.\n"
            "3. The browser exposes private API responses directly to the attacker's script."
        )
    return (
        f"1. An external attacker targets the weakness identified in {loc}.\n"
        "2. They craft malformed or unauthorized requests exploiting the missing security control.\n"
        "3. This expands the application's attack surface and risks unauthorized access or data disclosure."
    )


def build_agent_fix_prompt(finding: Finding) -> str:
    """Ensure fix_prompt is context-aware and ready to paste into Cursor, Lovable, Bolt, or Claude Dev."""
    existing = finding.fix_prompt.strip()
    loc = _line_span_label(finding)
    title = finding.title.strip() or finding.category

    # Preserve prompts that already explicitly reference the file path and concrete fix instructions.
    if finding.source_file in existing and len(existing) >= 80:
        return existing

    cwe_tag = f" ({finding.cwe})" if finding.cwe else ""
    return (
        f"Fix the {finding.severity.value} security vulnerability '{title}'{cwe_tag} in {loc}. "
        f"Context: {existing or finding.remediation_strategy} "
        f"Apply least-privilege validation and ensure no regression to existing functionality."
    )


def enrich_findings_remediation(findings: list[Finding]) -> list[Finding]:
    """Attach step-by-step Attack Scenarios and coding-agent Fix Prompts to every finding."""
    return [
        finding.model_copy(
            update={
                "attack_scenario": generate_attack_scenario(finding),
                "fix_prompt": build_agent_fix_prompt(finding),
            }
        )
        for finding in findings
    ]
