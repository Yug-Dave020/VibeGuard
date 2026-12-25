import type { Finding, ScanReport, Severity } from "@/types/scan";

export const CATEGORY_LABELS: Record<string, string> = {
  http_posture: "HTTP Posture",
  secret_exposure: "Secrets",
  exposed_endpoint: "Exposed Endpoints",
  static_analysis: "Static Analysis",
  semantic_logic: "Logic Audit",
  supply_chain: "Supply Chain",
  "Supply Chain": "Supply Chain",
  infrastructure: "Infrastructure",
  Infrastructure: "Infrastructure",
};

export function normalizeCategoryKey(category: string): string {
  const lower = category.trim().toLowerCase().replace(/\s+/g, "_");
  if (lower === "supply_chain") return "supply_chain";
  if (lower === "infrastructure") return "infrastructure";
  return lower;
}

export const SEVERITY_STYLES: Record<
  Severity,
  { dot: string; text: string; pill: string }
> = {
  CRITICAL: {
    dot: "bg-[#EF4444]",
    text: "text-[#EF4444]",
    pill: "border-[#EF4444]/30 bg-[#EF4444]/10 text-[#EF4444]",
  },
  HIGH: {
    dot: "bg-[#EF4444]",
    text: "text-[#F87171]",
    pill: "border-[#EF4444]/25 bg-[#EF4444]/10 text-[#F87171]",
  },
  MEDIUM: {
    dot: "bg-[#F59E0B]",
    text: "text-[#F59E0B]",
    pill: "border-[#F59E0B]/30 bg-[#F59E0B]/10 text-[#F59E0B]",
  },
  LOW: {
    dot: "bg-[#8A8F98]",
    text: "text-[#8A8F98]",
    pill: "border-white/[0.12] bg-white/[0.04] text-[#8A8F98]",
  },
};

export interface ParsedCodeLine {
  lineNo: string;
  code: string;
  highlighted: boolean;
}

export interface ParsedEvidence {
  summaryLine: string;
  codeLines: ParsedCodeLine[];
}

const SNIPPET_LINE_RE = /^([> ])\s*(\d+)\s\|\s?(.*)$/;

export function parseEvidenceSnippet(evidence: string): ParsedEvidence {
  const rawLines = evidence.split("\n");
  const codeLines: ParsedCodeLine[] = [];
  const summaryParts: string[] = [];

  for (const line of rawLines) {
    const match = SNIPPET_LINE_RE.exec(line);
    if (match) {
      codeLines.push({
        highlighted: match[1] === ">",
        lineNo: match[2],
        code: match[3],
      });
    } else if (codeLines.length === 0) {
      summaryParts.push(line);
    }
  }

  return {
    summaryLine: summaryParts.join(" ").trim() || evidence,
    codeLines,
  };
}

export function deriveFindingTitle(finding: Finding): string {
  if (finding.title && finding.title.trim().length > 0) {
    return finding.title.trim();
  }
  const firstLine = finding.evidence.split("\n")[0] ?? finding.evidence;
  const lower = firstLine.toLowerCase();

  if (firstLine.startsWith("Detected ")) {
    const label = firstLine.slice("Detected ".length).split(":")[0]?.trim();
    if (label) {
      if (label.startsWith("High-Entropy Secret Assigned")) {
        return "High-Entropy Secret Assigned";
      }
      if (label.startsWith("URL with Embedded Credentials")) {
        return "URL with Embedded Credentials";
      }
      return label;
    }
  }
  if (lower.includes("hardcoded provider api secret") || lower.includes("hardcoded api secret")) {
    return "Hardcoded Provider API Secret";
  }
  if (lower.includes("hallucinated ")) {
    const pkg = firstLine.split("'")[1];
    return pkg ? `Hallucinated Package (${pkg})` : "Hallucinated Dependency";
  }
  if (lower.includes("typosquatting")) {
    const pkg = firstLine.split("'")[1];
    return pkg ? `Typosquatting Risk (${pkg})` : "Potential Typosquatting";
  }
  if (lower.includes("zero-day")) {
    const pkg = firstLine.split("'")[1];
    return pkg ? `Newly Published Package (${pkg})` : "Zero-Day Dependency";
  }
  if (lower.includes("unverified ") && lower.includes("maintainer")) {
    const pkg = firstLine.split("'")[1];
    return pkg ? `Unverified Maintainer (${pkg})` : "Unverified Maintainer";
  }
  if (lower.includes("without a visible authentication check")) {
    return "Missing Route Handler Auth Check";
  }
  if (lower.includes('client component ("use client")')) {
    return "Server Secret / Model Leak in Client Component";
  }
  if (lower.includes("unvalidated next.js redirect")) {
    return "Unvalidated Redirect Payload";
  }
  if (lower.includes("enable row level security")) {
    return "Missing Row-Level Security (RLS)";
  }
  if (lower.includes("permissive supabase rls write policy")) {
    return "Public Write RLS Policy (USING true)";
  }
  if (lower.includes("raw sql query") || lower.includes("sql injection")) {
    return "Raw Non-Parameterized SQL Interpolation";
  }
  if (lower.includes("model_dump()") || lower.includes("__dict__")) {
    return "Unhandled Model Dump Exposure";
  }
  if (firstLine.includes("Strict-Transport-Security") || firstLine.includes("plaintext HTTP")) {
    return "Missing or Weak HSTS Policy";
  }
  if (firstLine.includes("Content-Security-Policy")) {
    return firstLine.includes("Missing")
      ? "Missing Content-Security-Policy"
      : "Permissive Content-Security-Policy";
  }
  if (firstLine.includes("X-Frame-Options")) {
    return "Missing Clickjacking Protection";
  }
  if (firstLine.includes("CORS") || firstLine.includes("Origin reflection")) {
    return "Overly Permissive CORS Policy";
  }
  if (firstLine.startsWith("Cookie '")) {
    const name = firstLine.split("'")[1] ?? "session";
    return `Insecure Cookie Flags (${name})`;
  }
  if (firstLine.includes("/.env")) {
    return "Publicly Exposed /.env File";
  }
  if (firstLine.includes("/.git/config")) {
    return "Publicly Exposed /.git/config";
  }
  if (firstLine.includes("/swagger.json")) {
    return "Public OpenAPI Schema (/swagger.json)";
  }
  if (firstLine.includes("/api-docs")) {
    return "Public Interactive API Docs (/api-docs)";
  }
  return CATEGORY_LABELS[finding.category] ?? finding.category;
}

export function deriveAttackScenario(finding: Finding): string {
  if (finding.attack_scenario && finding.attack_scenario.trim().length > 0) {
    return finding.attack_scenario.trim();
  }
  const titleLower = (finding.title ?? "").toLowerCase();
  const ev = finding.evidence.toLowerCase();
  if (titleLower.startsWith("cve:") || ev.includes("cve-")) {
    return "Publicly disclosed CVEs in pinned dependencies are continuously scanned by automated exploit bots; an attacker can trigger known remote code execution, DoS, or auth-bypass flaws against this vulnerable package version.";
  }
  if (titleLower.startsWith("iac:") || finding.category.toLowerCase() === "infrastructure") {
    return "Infrastructure-as-Code and container misconfigurations (such as running containers as root or exposing privileged ports) expand blast radius, turning an application-level flaw into host or cluster compromise.";
  }
  if (ev.includes("hallucinated ")) {
    return "An attacker can register this nonexistent LLM-hallucinated package name on the public registry (slopsquatting) and execute arbitrary malicious code on every developer machine or CI runner that installs dependencies.";
  }
  if (ev.includes("typosquatting")) {
    return "Malicious actors publish packages with near-identical spellings of popular libraries to steal environment variables, SSH keys, or cloud credentials during install or import.";
  }
  if (ev.includes("zero-day")) {
    return "Dependencies published less than 7 days ago have minimal community vetting and are a common vector for short-lived supply-chain compromise campaigns.";
  }
  if (ev.includes("unverified ") && ev.includes("maintainer")) {
    return "Packages lacking maintainer provenance or linked source repositories cannot be audited easily and carry heightened risk of covert backdoors or account takeover.";
  }
  if (ev.includes("without a visible authentication check")) {
    return "An unauthenticated attacker can invoke this mutating API route directly with crafted JSON payloads to create, modify, or delete records belonging to any user.";
  }
  if (ev.includes('client component ("use client")')) {
    return "Importing server secrets or privileged database clients in a Client Component risks bundling credentials into browser JavaScript or leaking private fields to every visitor.";
  }
  if (ev.includes("unvalidated next.js redirect")) {
    return "An attacker can craft a phishing link on your trusted domain that redirects victims straight to a credential-harvesting site via the unvalidated query parameter.";
  }
  if (ev.includes("enable row level security")) {
    return "Without RLS enabled on a Supabase public schema table, anyone holding the public browser anon key can query, insert, or wipe every row via the PostgREST API.";
  }
  if (ev.includes("permissive supabase rls write policy")) {
    return "A write policy evaluating to USING/WITH CHECK (true) permits any external client using the anon key to overwrite or delete other tenants' records.";
  }
  if (ev.includes("raw sql query") || ev.includes("sql injection")) {
    return "Injecting SQL syntax into the interpolated variable allows attackers to dump entire database tables, bypass login checks, or corrupt production data.";
  }
  if (ev.includes("model_dump()") || ev.includes("__dict__")) {
    return "Returning raw ORM or internal model dumps can accidentally serialize password hashes, internal flags, API tokens, or PII into public API responses.";
  }
  if (ev.includes("supabase service_role")) {
    return "Any visitor can extract this JWT from browser DevTools and query Supabase directly with full admin privileges, bypassing every Row Level Security (RLS) policy to read, modify, or delete all user data.";
  }
  if (ev.includes("stripe live")) {
    return "An attacker inspecting the client JavaScript bundle can harvest the live Stripe secret key to issue fraudulent refunds, exfiltrate customer payment metadata, or manipulate billing subscriptions.";
  }
  if (ev.includes("openai api key")) {
    return "Anyone loading the page can copy the bundled OpenAI key and exhaust your billing quota, access private fine-tuned models, or read uploaded files tied to that project.";
  }
  if (ev.includes("firebase api key")) {
    return "If Firestore or Realtime Database rules are misconfigured or the API key lacks HTTP referrer restrictions, attackers can invoke Google Cloud APIs directly against your quota.";
  }
  if (finding.category === "secret_exposure") {
    return "Hardcoded credentials committed to source or bundled into browser JavaScript are scraped automatically and replayed from external hosts.";
  }
  if (ev.includes("/.env")) {
    return "An unauthenticated GET request to /.env discloses database connection strings, API keys, and signing secrets in plain text, enabling full infrastructure takeover.";
  }
  if (ev.includes("/.git/config")) {
    return "Exposed Git metadata lets attackers enumerate internal repository URLs, embedded credentials, and reconstruct proprietary source code via /.git object traversal.";
  }
  if (ev.includes("/swagger.json") || ev.includes("/api-docs")) {
    return "Publicly accessible API documentation maps every internal route, parameter schema, and admin endpoint, accelerating automated authorization-bypass probing.";
  }
  if (ev.includes("cors") || ev.includes("origin reflection")) {
    return "A malicious website visited by an authenticated user can issue cross-origin requests and read sensitive API responses directly from the victim's browser session.";
  }
  if (ev.includes("cookie")) {
    return "Cookies missing HttpOnly can be stolen via XSS via document.cookie; missing Secure permits interception over downgraded HTTP links; missing SameSite increases CSRF exposure.";
  }
  if (ev.includes("x-frame-options")) {
    return "An attacker can embed the application inside an invisible cross-origin iframe and trick authenticated users into clicking sensitive buttons (clickjacking).";
  }
  if (ev.includes("content-security-policy")) {
    return "Without a strict CSP restricting script origins, any reflected or stored XSS injection can load arbitrary external payloads and exfiltrate session tokens.";
  }
  if (ev.includes("strict-transport-security") || ev.includes("plaintext http")) {
    return "On untrusted Wi-Fi networks, an on-path attacker can strip HTTPS on initial navigation (SSL stripping) and intercept credentials or session cookies in transit.";
  }
  return "An external attacker can leverage this configuration gap to expand attack surface or escalate minor bugs into account compromise.";
}

export const SAMPLE_SCAN_LATENCY_MS = 1420;

export const SAMPLE_SCAN_REPORT: ScanReport = {
  scan_id: "sample-vb-2026-001",
  target: "https://invoice-flow-demo.vercel.app/",
  status: "COMPLETED",
  created_at: "2026-12-23T22:30:00.000Z",
  completed_at: "2026-12-23T22:30:01.420Z",
  security_audit: {
    overall_risk_score: 66.0,
    security_score: 34.0,
    grade: "F",
    summary:
      "Grade F (34/100) — detected 5 finding(s): 1 critical, 1 high, 3 medium.",
    findings: [
      {
        finding_id: "sample-f-1",
        title: "Supabase service_role Key",
        category: "secret_exposure",
        cwe: "CWE-798",
        severity: "CRITICAL",
        source_file:
          "https://invoice-flow-demo.vercel.app/_next/static/chunks/app/dashboard/page-8f3c1b.js",
        line_range: { start: 1, end: 1 },
        evidence:
          "Detected Supabase service_role Key: eyJhbG...M5nO (signature entropy: 5.29 bits/char)",
        remediation_strategy:
          "Immediately rotate the Supabase service_role key in Project Settings > API. The service_role key bypasses Row Level Security (RLS) and must only run on trusted servers.",
        fix_prompt:
          "Replace the client-side Supabase service_role key in app/dashboard/page.tsx with NEXT_PUBLIC_SUPABASE_ANON_KEY, enforce Row Level Security (RLS) policies on all tables, and move admin queries to server-side Route Handlers using process.env.SUPABASE_SERVICE_ROLE_KEY.",
      },
      {
        finding_id: "sample-f-2",
        title: "Wildcard CORS Origin",
        category: "http_posture",
        cwe: "CWE-942",
        severity: "HIGH",
        source_file: "https://invoice-flow-demo.vercel.app/",
        line_range: { start: 1, end: 1 },
        evidence:
          "Overly permissive CORS header: Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
        remediation_strategy:
          "Replace wildcard CORS with an explicit allowlist of trusted production origins and disable credentials for untrusted origins.",
        fix_prompt:
          "Update CORS headers in next.config.mjs and API middleware to check req.headers.origin against an explicit allowlist of production domains instead of returning '*'.",
      },
      {
        finding_id: "sample-f-3",
        title: "Exposed API Schema: /swagger.json",
        category: "exposed_endpoint",
        cwe: "CWE-200",
        severity: "MEDIUM",
        source_file: "https://invoice-flow-demo.vercel.app/swagger.json",
        line_range: { start: 1, end: 1 },
        evidence:
          "Public OpenAPI/Swagger schema exposed at /swagger.json (spec=3.1.0, paths=19).",
        remediation_strategy:
          "Disable public OpenAPI schema endpoints in production or gate them behind admin authentication.",
        fix_prompt:
          "Gate /swagger.json so it is only registered when process.env.NODE_ENV !== 'production' or behind an authenticated admin session check.",
      },
      {
        finding_id: "sample-f-4",
        title: "Missing Content-Security-Policy",
        category: "http_posture",
        cwe: "CWE-693",
        severity: "MEDIUM",
        source_file: "https://invoice-flow-demo.vercel.app/",
        line_range: { start: 1, end: 1 },
        evidence: "Missing Content-Security-Policy (CSP) response header.",
        remediation_strategy:
          "Define a restrictive Content-Security-Policy limiting script-src, object-src, and frame-ancestors to trusted origins.",
        fix_prompt:
          "Add a Next.js middleware.ts that generates a per-request cryptographic nonce and sets a strict Content-Security-Policy header with frame-ancestors 'none'.",
      },
      {
        finding_id: "sample-f-5",
        title: "Insecure Cookie Flags: vg_session",
        category: "http_posture",
        cwe: "CWE-1004",
        severity: "MEDIUM",
        source_file: "https://invoice-flow-demo.vercel.app/",
        line_range: { start: 1, end: 1 },
        evidence:
          "Cookie 'vg_session' is missing security flags: HttpOnly, SameSite.",
        remediation_strategy:
          "Set HttpOnly, Secure, and SameSite=Lax on the 'vg_session' authentication cookie.",
        fix_prompt:
          "Update cookies().set('vg_session', token, { httpOnly: true, secure: true, sameSite: 'lax', path: '/' }) in your auth callback route.",
      },
    ],
  },
  product_uniqueness_report: {
    meaningfulness_score: 76,
    uniqueness_score: 48,
    modernity_score: 74,
    security_posture_score: 34,
    verdict:
      "Solves a clear freelance invoicing workflow with clean two-click creation and solid responsive spacing, but leans heavily on uncustomized SaaS boilerplate. Differentiating the core workflow and adding loading/error guardrails would turn this prototype into a defensible product.",
    strengths: [
      "Primary invoice creation flow completes in 2 clicks with crisp inline form validation.",
      "Clean Next.js App Router structure separating dashboard views from API route handlers.",
      "Responsive layout scales cleanly across desktop and mobile viewports.",
    ],
    market_risks: [
      "Landing hero and pricing blocks closely mirror default v0/shadcn starter templates — Mitigation: replace generic feature grids with an interactive invoice preview tied to real client tax presets.",
      "PDF preview modal loads synchronously without loading skeletons, error boundaries, or cancel states — Mitigation: stream PDF generation with an AbortController and render an inline fallback banner on render failure.",
      "Empty dashboard states rely on placeholder text instead of guided first-invoice onboarding — Mitigation: add a one-click sample invoice template and progress checklist for new workspaces.",
    ],
  },
};
