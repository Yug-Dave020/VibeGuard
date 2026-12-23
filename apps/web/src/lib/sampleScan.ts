import type { Finding, ScanReport, Severity } from "@/types/scan";

export const CATEGORY_LABELS: Record<string, string> = {
  http_posture: "HTTP Posture",
  secret_exposure: "JS Secrets",
  exposed_endpoint: "Exposed Endpoints",
};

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

export function deriveFindingTitle(finding: Finding): string {
  const ev = finding.evidence;
  if (ev.startsWith("Detected ")) {
    const label = ev.slice("Detected ".length).split(":")[0]?.trim();
    if (label) return label;
  }
  if (ev.includes("Strict-Transport-Security") || ev.includes("plaintext HTTP")) {
    return "Missing or Weak HSTS Policy";
  }
  if (ev.includes("Content-Security-Policy")) {
    return ev.includes("Missing")
      ? "Missing Content-Security-Policy"
      : "Permissive Content-Security-Policy";
  }
  if (ev.includes("X-Frame-Options")) {
    return "Missing Clickjacking Protection";
  }
  if (ev.includes("CORS") || ev.includes("Origin reflection")) {
    return "Overly Permissive CORS Policy";
  }
  if (ev.startsWith("Cookie '")) {
    const name = ev.split("'")[1] ?? "session";
    return `Insecure Cookie Flags (${name})`;
  }
  if (ev.includes("/.env")) {
    return "Publicly Exposed /.env File";
  }
  if (ev.includes("/.git/config")) {
    return "Publicly Exposed /.git/config";
  }
  if (ev.includes("/swagger.json")) {
    return "Public OpenAPI Schema (/swagger.json)";
  }
  if (ev.includes("/api-docs")) {
    return "Public Interactive API Docs (/api-docs)";
  }
  return CATEGORY_LABELS[finding.category] ?? finding.category;
}

export function deriveAttackScenario(finding: Finding): string {
  const ev = finding.evidence.toLowerCase();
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
    return "Hardcoded credentials shipped inside browser-accessible JavaScript can be scraped automatically within minutes of deployment and replayed from any external host.";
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
  return "An external attacker can leverage this configuration gap to expand attack surface or escalate minor client-side bugs into account compromise.";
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
    uniqueness_score: 48.0,
    ux_quality_score: 74.0,
    summary:
      "Functional SaaS workflow with solid responsive spacing, but relies heavily on uncustomized shadcn/v0 landing blocks and generic copy.",
    template_similarity_notes: [
      "Hero layout and 3-column pricing table closely mirror default v0/Next.js SaaS starter templates.",
      "Empty dashboard states use generic placeholder copy without guided first-invoice onboarding.",
      "Iconography and CTA phrasing ('Supercharge your workflow') repeat common AI-generated boilerplate.",
    ],
    ux_observations: [
      "Primary invoice creation flow completes in 2 clicks with clear inline validation.",
      "Keyboard navigation works across top-level nav links, but table row actions lack focus indicators.",
      "PDF preview modal loads synchronously without a skeleton or cancel state on slow connections.",
    ],
    differentiation_recommendations: [
      "Replace generic hero copy with an interactive live invoice calculator showing real multi-currency tax calculation.",
      "Add keyboard-first invoice triage (j/k navigation and quick status updates) tailored to freelance power users.",
      "Introduce custom domain-specific empty states and opinionated status workflows (Draft → Sent → Overdue → Paid).",
    ],
  },
};
