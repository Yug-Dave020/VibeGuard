"use client";

import { useEffect, useState } from "react";
import { animate, motion } from "framer-motion";
import {
  AlertTriangle,
  CheckCircle2,
  Layers,
  Play,
  ShieldCheck,
} from "lucide-react";
import { SpotlightSurface } from "@/components/SpotlightSurface";
import type { ProductUniquenessReport } from "@/types/scan";

interface ParsedMarketRisk {
  risk: string;
  mitigation: string | null;
}

const MITIGATION_SPLIT_RE = /\s*(?:—|--|-)\s*Mitigation:\s*/i;

function parseMarketRisk(item: string): ParsedMarketRisk {
  const match = MITIGATION_SPLIT_RE.exec(item);
  if (!match) {
    return { risk: item.trim(), mitigation: null };
  }
  const risk = item.slice(0, match.index).trim();
  const mitigation = item.slice(match.index + match[0].length).trim();
  if (!risk || !mitigation) {
    return { risk: item.trim(), mitigation: null };
  }
  return { risk, mitigation };
}

interface MetricCardProps {
  label: string;
  subtitle: string;
  score: number;
  deterministic?: boolean;
}

function scoreColor(score: number): string {
  if (score >= 75) return "#10B981";
  if (score >= 50) return "#F59E0B";
  return "#EF4444";
}

function RadialMetricCard({
  label,
  subtitle,
  score,
  deterministic = false,
}: MetricCardProps) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const [displayScore, setDisplayScore] = useState(0);

  useEffect(() => {
    const controls = animate(0, clamped, {
      duration: 0.65,
      ease: [0.16, 1, 0.3, 1],
      onUpdate: (latest) => setDisplayScore(Math.round(latest)),
    });
    return () => controls.stop();
  }, [clamped]);

  const radius = 34;
  const circumference = 2 * Math.PI * radius;
  const strokeColor = scoreColor(clamped);

  return (
    <SpotlightSurface
      spotlightSize={220}
      className="rounded-xl border border-white/[0.08] bg-[#0F1012] p-5 transition-colors duration-150 hover:border-white/[0.16]"
    >
      <div className="flex items-start justify-between gap-2">
        <div>
          <h3 className="text-xs font-semibold text-[#F7F8F8]">{label}</h3>
          <p className="mt-0.5 text-[11px] text-[#8A8F98]">{subtitle}</p>
        </div>
        {deterministic ? (
          <span className="inline-flex shrink-0 items-center gap-1 rounded border border-white/[0.08] bg-[#15171A] px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-wider text-[#8A8F98]">
            <ShieldCheck className="h-2.5 w-2.5 text-[#10B981]" />
            Audit
          </span>
        ) : null}
      </div>

      <div className="mt-4 flex items-center justify-center">
        <div className="relative flex h-24 w-24 items-center justify-center">
          <svg
            viewBox="0 0 84 84"
            className="-rotate-90 h-full w-full"
            aria-label={`${label}: ${clamped} out of 100`}
          >
            <circle
              cx="42"
              cy="42"
              r={radius}
              fill="none"
              stroke="rgba(255,255,255,0.08)"
              strokeWidth="6"
            />
            <motion.circle
              cx="42"
              cy="42"
              r={radius}
              fill="none"
              stroke={strokeColor}
              strokeWidth="6"
              strokeLinecap="round"
              strokeDasharray={circumference}
              initial={{ strokeDashoffset: circumference }}
              animate={{
                strokeDashoffset: circumference * (1 - clamped / 100),
              }}
              transition={{ duration: 0.7, ease: [0.16, 1, 0.3, 1] }}
            />
          </svg>
          <div className="absolute inset-0 flex flex-col items-center justify-center">
            <span className="font-mono text-xl font-semibold leading-none tabular-nums text-[#F7F8F8]">
              {displayScore}
            </span>
            <span className="mt-0.5 font-mono text-[10px] tabular-nums text-[#8A8F98]">
              /100
            </span>
          </div>
        </div>
      </div>
    </SpotlightSurface>
  );
}

interface ProductReportViewProps {
  report: ProductUniquenessReport | null;
  target: string | null;
  hasScan: boolean;
  onRunSample: () => void;
}

export function ProductReportView({
  report,
  target,
  hasScan,
  onRunSample,
}: ProductReportViewProps) {
  if (!report) {
    return (
      <motion.section
        initial={{ opacity: 0, y: 6 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.2 }}
        className="mx-auto max-w-3xl rounded-xl border border-white/[0.08] bg-[#0F1012] p-8 text-center"
      >
        <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-lg border border-white/[0.1] bg-[#15171A] text-[#8A8F98]">
          <Layers className="h-4 w-4" />
        </div>
        <h2 className="mt-4 text-sm font-semibold text-[#F7F8F8]">
          {hasScan
            ? "No Product & Uniqueness Report for This Scan"
            : "Product Viability & Uniqueness Report"}
        </h2>
        <p className="mx-auto mt-1.5 max-w-md text-xs leading-relaxed text-[#8A8F98]">
          {hasScan
            ? "This scan completed without Mode C product analysis (older scan record or LLM_API_KEY not configured on the worker). Your Security Audit results remain intact."
            : "Run a repository or live URL scan with an LLM provider configured to evaluate problem clarity, differentiation, and UX modernity independently from security findings."}
        </p>
        <button
          type="button"
          onClick={onRunSample}
          className="mt-5 inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#15171A] px-3.5 py-2 text-xs font-medium text-[#F7F8F8] transition-colors hover:border-white/[0.2]"
        >
          <Play className="h-3.5 w-3.5 text-[#5E6AD2]" />
          Load Sample Product Report
        </button>
      </motion.section>
    );
  }

  return (
    <motion.section
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="space-y-5"
    >
      <div className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#0F1012] p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-mono text-[11px] uppercase tracking-wider text-[#8A8F98]">
            Executive Product Verdict
          </span>
          <span className="rounded-md border border-white/[0.08] bg-[#15171A] px-2 py-0.5 font-mono text-[10px] text-[#8A8F98]">
            Mode C · Isolated from Security Findings
          </span>
        </div>

        <p className="mt-3 text-sm leading-relaxed text-[#F7F8F8]">
          {report.verdict}
        </p>

        {target ? (
          <div className="vg-scroll mt-4 overflow-x-auto whitespace-nowrap border-t border-white/[0.06] pt-3 font-mono text-xs text-[#8A8F98]">
            Target: {target}
          </div>
        ) : null}
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <RadialMetricCard
          label="Meaningfulness"
          subtitle="Problem clarity & real utility"
          score={report.meaningfulness_score}
        />
        <RadialMetricCard
          label="Uniqueness"
          subtitle="Original IP vs boilerplate"
          score={report.uniqueness_score}
        />
        <RadialMetricCard
          label="Modernity"
          subtitle="UX architecture & polish"
          score={report.modernity_score}
        />
        <RadialMetricCard
          label="Security Posture"
          subtitle="Phase 2 + 3 audit score"
          score={report.security_posture_score}
          deterministic
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-xl border border-white/[0.08] bg-[#0F1012] p-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-[#F7F8F8]">
              <CheckCircle2 className="h-4 w-4 text-[#10B981]" />
              Strengths
            </div>
            <span className="font-mono text-[11px] tabular-nums text-[#8A8F98]">
              {report.strengths.length}
            </span>
          </div>

          {report.strengths.length === 0 ? (
            <p className="mt-3 text-xs text-[#8A8F98]">
              No specific engineering strengths recorded.
            </p>
          ) : (
            <ul className="mt-3.5 space-y-2.5 text-xs leading-relaxed text-[#8A8F98]">
              {report.strengths.map((item, idx) => (
                <li
                  key={idx}
                  className="flex items-start gap-2.5 rounded-lg border border-white/[0.05] bg-[#08090A]/70 p-3 text-[#F7F8F8]/85"
                >
                  <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-[#10B981]" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="rounded-xl border border-white/[0.08] bg-[#0F1012] p-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-[#F7F8F8]">
              <AlertTriangle className="h-4 w-4 text-[#F59E0B]" />
              Market Risks
            </div>
            <span className="font-mono text-[11px] tabular-nums text-[#8A8F98]">
              {report.market_risks.length}
            </span>
          </div>

          {report.market_risks.length === 0 ? (
            <p className="mt-3 text-xs text-[#8A8F98]">
              No major product or scalability risks flagged.
            </p>
          ) : (
            <ul className="mt-3.5 space-y-2.5 text-xs leading-relaxed text-[#8A8F98]">
              {report.market_risks.map((item, idx) => {
                const parsed = parseMarketRisk(item);
                return (
                  <li
                    key={idx}
                    className="flex items-start gap-2.5 rounded-lg border border-white/[0.05] bg-[#08090A]/70 p-3"
                  >
                    <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-[#F59E0B]" />
                    <div className="min-w-0 flex-1">
                      <p className="font-medium leading-relaxed text-[#F7F8F8]/90">
                        {parsed.risk}
                      </p>
                      {parsed.mitigation ? (
                        <p className="mt-1.5 border-l border-white/[0.1] pl-2.5 text-[11px] leading-relaxed text-[#8A8F98]">
                          <span className="mr-1.5 inline-block rounded border border-white/[0.08] bg-[#15171A] px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-wider text-[#10B981]">
                            Mitigation
                          </span>
                          {parsed.mitigation}
                        </p>
                      ) : null}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </div>
    </motion.section>
  );
}
