"use client";

import { ArrowRight, Cpu, FileCheck2, Link2 } from "lucide-react";

const HOW_IT_WORKS_STEPS = [
  {
    step: "01",
    title: "Paste URL or Repo",
    detail: "Live URL, public GitHub repo, or .zip archive",
    icon: Link2,
  },
  {
    step: "02",
    title: "Hybrid Static + LLM Scan",
    detail: "Semgrep, Trivy, secrets & logic-flaw review",
    icon: Cpu,
  },
  {
    step: "03",
    title: "Actionable Fixes & Product Report",
    detail: "Copy-ready fix prompts + Mode C scorecard",
    icon: FileCheck2,
  },
] as const;

export function OnboardingHero() {
  return (
    <div className="mb-6 text-center">
      <h1 className="text-2xl font-semibold tracking-tight text-[#F7F8F8] sm:text-[32px] sm:leading-tight">
        Audit vibe-coded apps before you ship
      </h1>
      <p className="mx-auto mt-2.5 max-w-2xl text-sm leading-relaxed text-[#8A8F98]">
        VibeGuard pairs deep Security Auditing (static rules, CVEs, secret
        entropy, and LLM logic review) with an independent Mode C Product
        Viability &amp; Uniqueness Report.
      </p>

      <ol
        aria-label="How VibeGuard works"
        className="mt-5 grid grid-cols-1 gap-2.5 text-left sm:grid-cols-3"
      >
        {HOW_IT_WORKS_STEPS.map((item, idx) => {
          const Icon = item.icon;
          return (
            <li
              key={item.step}
              className="relative flex items-start gap-2.5 rounded-xl border border-white/[0.08] bg-[#0F1012]/75 px-3.5 py-3"
            >
              <span className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-white/[0.08] bg-[#15171A] text-[#8A8F98]">
                <Icon className="h-3.5 w-3.5" />
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-1.5">
                  <span className="font-mono text-[10px] tabular-nums text-[#5E6AD2]">
                    {item.step}
                  </span>
                  <span className="truncate text-xs font-medium text-[#F7F8F8]">
                    {item.title}
                  </span>
                </div>
                <p className="mt-0.5 text-[11px] leading-snug text-[#8A8F98]">
                  {item.detail}
                </p>
              </div>
              {idx < HOW_IT_WORKS_STEPS.length - 1 ? (
                <ArrowRight
                  aria-hidden="true"
                  className="pointer-events-none absolute -right-2.5 top-1/2 z-10 hidden h-3.5 w-3.5 -translate-y-1/2 text-[#8A8F98]/60 sm:block"
                />
              ) : null}
            </li>
          );
        })}
      </ol>
    </div>
  );
}
