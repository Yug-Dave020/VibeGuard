"use client";

import { Fragment, useEffect, useState } from "react";
import { ArrowRight, Cpu, FileCheck2, Link2 } from "lucide-react";

const HOW_IT_WORKS_STEPS = [
  {
    step: "01",
    title: "Paste URL or Repo",
    detail: "Live URL, public GitHub repo, or .zip archive",
    icon: Link2,
    cardDelayMs: 0,
    arrowDelayMs: 500,
  },
  {
    step: "02",
    title: "Hybrid Static + LLM Scan",
    detail: "Semgrep, Trivy, secrets & logic-flaw review",
    icon: Cpu,
    cardDelayMs: 1000,
    arrowDelayMs: 1500,
  },
  {
    step: "03",
    title: "Actionable Fixes & Report",
    detail: "Copy-ready fix prompts + Mode C scorecard",
    icon: FileCheck2,
    cardDelayMs: 2000,
    arrowDelayMs: null,
  },
] as const;

const STEP_CYCLE_MS = 2800;

export function OnboardingHero() {
  const [activeStep, setActiveStep] = useState(0);
  const [hoveredStep, setHoveredStep] = useState<number | null>(null);
  const [reducedMotion, setReducedMotion] = useState(false);

  useEffect(() => {
    const media = window.matchMedia("(prefers-reduced-motion: reduce)");
    const update = () => setReducedMotion(media.matches);
    update();
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);

  useEffect(() => {
    if (hoveredStep !== null || reducedMotion) return;
    const timer = window.setInterval(() => {
      setActiveStep((prev) => (prev + 1) % HOW_IT_WORKS_STEPS.length);
    }, STEP_CYCLE_MS);
    return () => window.clearInterval(timer);
  }, [hoveredStep, reducedMotion]);

  const highlightedStep = hoveredStep ?? activeStep;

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
        className="mt-5 grid grid-cols-1 gap-2.5 text-left sm:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)_auto_minmax(0,1fr)] sm:items-stretch sm:gap-3"
      >
        {HOW_IT_WORKS_STEPS.map((item, idx) => {
          const Icon = item.icon;
          const isActive = reducedMotion
            ? hoveredStep === null || hoveredStep === idx
            : highlightedStep === idx;

          return (
            <Fragment key={item.step}>
              <li className="h-full">
                <div
                  className="vg-step-enter h-full motion-reduce:animate-none"
                  style={{ animationDelay: `${item.cardDelayMs}ms` }}
                >
                  <div
                    onMouseEnter={() => setHoveredStep(idx)}
                    onMouseLeave={() => setHoveredStep(null)}
                    className={`flex h-full items-start gap-2.5 rounded-xl border bg-[#0F1012]/75 px-3 py-3 transition-all duration-300 motion-reduce:transition-none ${
                      isActive
                        ? "border-zinc-600 opacity-100"
                        : "border-zinc-800/80 opacity-65"
                    }`}
                  >
                    <span
                      className={`mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-md border bg-[#15171A] transition-colors duration-300 motion-reduce:transition-none ${
                        isActive
                          ? "border-zinc-700 text-[#F7F8F8]"
                          : "border-white/[0.08] text-[#8A8F98]"
                      }`}
                    >
                      <Icon className="h-3.5 w-3.5" />
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono text-[10px] tabular-nums text-zinc-400">
                          {item.step}
                        </span>
                        <span className="whitespace-nowrap text-xs font-medium text-[#F7F8F8]">
                          {item.title}
                        </span>
                      </div>
                      <p className="mt-0.5 text-[11px] leading-snug text-[#8A8F98]">
                        {item.detail}
                      </p>
                    </div>
                  </div>
                </div>
              </li>

              {item.arrowDelayMs !== null ? (
                <li
                  aria-hidden="true"
                  className="hidden items-center justify-center sm:flex"
                >
                  <span
                    className="vg-step-enter block motion-reduce:animate-none"
                    style={{ animationDelay: `${item.arrowDelayMs}ms` }}
                  >
                    <ArrowRight
                      className={`h-3.5 w-3.5 transition-colors duration-300 motion-reduce:transition-none ${
                        highlightedStep === idx
                          ? "text-zinc-300"
                          : "text-zinc-600"
                      }`}
                    />
                  </span>
                </li>
              ) : null}
            </Fragment>
          );
        })}
      </ol>
    </div>
  );
}
