"use client";

import { useEffect, useState } from "react";
import { animate } from "framer-motion";
import { Clock, ExternalLink } from "lucide-react";
import type { ScanReport, SecurityGrade, Severity } from "@/types/scan";

const GRADE_ACCENT: Record<SecurityGrade, string> = {
  A: "border-[#10B981]/35 bg-[#10B981]/10 text-[#10B981]",
  B: "border-[#10B981]/30 bg-[#10B981]/10 text-[#10B981]",
  C: "border-[#F59E0B]/35 bg-[#F59E0B]/10 text-[#F59E0B]",
  D: "border-[#F59E0B]/35 bg-[#F59E0B]/10 text-[#F59E0B]",
  F: "border-[#EF4444]/35 bg-[#EF4444]/10 text-[#EF4444]",
};

const SEVERITY_CONFIG: ReadonlyArray<{
  key: Severity;
  label: string;
  dot: string;
}> = [
  { key: "CRITICAL", label: "CRIT", dot: "bg-[#EF4444]" },
  { key: "HIGH", label: "HIGH", dot: "bg-[#F87171]" },
  { key: "MEDIUM", label: "MED", dot: "bg-[#F59E0B]" },
  { key: "LOW", label: "LOW", dot: "bg-[#8A8F98]" },
];

interface TelemetryStripProps {
  report: ScanReport;
  latencyMs: number | null;
  isSample: boolean;
}

export function TelemetryStrip({
  report,
  latencyMs,
  isSample,
}: TelemetryStripProps) {
  const { security_audit: audit } = report;
  const grade: SecurityGrade = audit.grade ?? "F";
  const targetScore = Math.round(audit.security_score ?? 0);
  const [displayScore, setDisplayScore] = useState(0);

  useEffect(() => {
    const controls = animate(0, targetScore, {
      duration: 0.65,
      ease: [0.16, 1, 0.3, 1],
      onUpdate: (latest) => setDisplayScore(Math.round(latest)),
    });
    return () => controls.stop();
  }, [targetScore, report.scan_id]);

  const counts: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
  for (const finding of audit.findings) {
    counts[finding.severity] += 1;
  }

  return (
    <section className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#0F1012]">
      <div className="flex flex-col gap-4 p-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-4">
          <div className="flex shrink-0 items-center gap-3">
            <div
              className={`flex h-11 w-11 items-center justify-center rounded-lg border font-mono text-xl font-semibold tabular-nums ${GRADE_ACCENT[grade]}`}
            >
              {grade}
            </div>
            <div>
              <div className="flex items-baseline gap-1">
                <span className="font-mono text-2xl font-semibold leading-none tabular-nums text-[#F7F8F8]">
                  {displayScore}
                </span>
                <span className="font-mono text-xs tabular-nums text-[#8A8F98]">
                  /100
                </span>
              </div>
              <p className="mt-1 text-[11px] font-medium uppercase tracking-wider text-[#8A8F98]">
                Security Score
              </p>
            </div>
          </div>

          <div className="hidden h-8 w-px bg-white/[0.08] sm:block" />

          <div className="flex flex-wrap items-center gap-2">
            {SEVERITY_CONFIG.map((item) => (
              <div
                key={item.key}
                className="flex items-center gap-1.5 rounded-md border border-white/[0.06] bg-[#08090A] px-2.5 py-1.5"
              >
                <span className={`h-1.5 w-1.5 rounded-full ${item.dot}`} />
                <span className="font-mono text-[11px] text-[#8A8F98]">
                  {item.label}
                </span>
                <span className="font-mono text-xs font-semibold tabular-nums text-[#F7F8F8]">
                  {counts[item.key]}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-3 border-t border-white/[0.06] pt-3 lg:border-t-0 lg:pt-0">
          {isSample ? (
            <span className="rounded-md border border-[#5E6AD2]/35 bg-[#5E6AD2]/10 px-2 py-1 font-mono text-[11px] text-[#A5AEF3]">
              SAMPLE REPORT
            </span>
          ) : null}

          <div className="flex items-center gap-1.5 rounded-md border border-white/[0.06] bg-[#08090A] px-2.5 py-1.5 font-mono text-xs tabular-nums text-[#8A8F98]">
            <Clock className="h-3.5 w-3.5 text-[#8A8F98]" />
            <span className="text-[#F7F8F8]">
              {latencyMs !== null ? `${(latencyMs / 1000).toFixed(2)}s` : "—"}
            </span>
          </div>
        </div>
      </div>

      <div className="flex items-center gap-2 border-t border-white/[0.06] bg-[#08090A]/70 px-4 py-2">
        <ExternalLink className="h-3.5 w-3.5 shrink-0 text-[#8A8F98]" />
        <div className="vg-scroll min-w-0 flex-1 overflow-x-auto whitespace-nowrap font-mono text-xs text-[#8A8F98]">
          {report.target}
        </div>
      </div>
    </section>
  );
}
