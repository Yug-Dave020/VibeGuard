export default function HomePage() {
  const apiUrl = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

  return (
    <main className="mx-auto flex min-h-screen max-w-4xl flex-col justify-center px-6 py-16">
      <div className="space-y-6 rounded-2xl border border-zinc-800 bg-zinc-900/60 p-8">
        <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
          Monorepo Boilerplate Ready
        </div>

        <div className="space-y-2">
          <h1 className="text-3xl font-semibold tracking-tight text-white">
            VibeGuard
          </h1>
          <p className="text-sm text-zinc-400">
            Hybrid security and product-quality scanner for AI-generated
            (&ldquo;vibe-coded&rdquo;) web applications.
          </p>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <section className="rounded-xl border border-zinc-800 bg-zinc-950/70 p-5">
            <h2 className="text-sm font-medium text-zinc-100">
              Security Audit
            </h2>
            <p className="mt-1 text-xs text-zinc-400">
              Static Semgrep rules, secret entropy checks, registry validation,
              and semantic LLM vulnerability auditing.
            </p>
          </section>

          <section className="rounded-xl border border-zinc-800 bg-zinc-950/70 p-5">
            <h2 className="text-sm font-medium text-zinc-100">
              Product &amp; Uniqueness Report
            </h2>
            <p className="mt-1 text-xs text-zinc-400">
              Strictly separated originality, template-similarity, and UX
              quality analysis.
            </p>
          </section>
        </div>

        <footer className="flex items-center justify-between border-t border-zinc-800 pt-4 text-xs text-zinc-500">
          <span>API Gateway: {apiUrl}</span>
          <span>Phase 1: Core Scaffold</span>
        </footer>
      </div>
    </main>
  );
}
