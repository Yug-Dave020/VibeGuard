"use client";

import { motion } from "framer-motion";
import { Compass, Layers, LayoutGrid } from "lucide-react";
import type { ProductUniquenessReport } from "@/types/scan";

interface ProductReportViewProps {
  report: ProductUniquenessReport;
}

export function ProductReportView({ report }: ProductReportViewProps) {

  return (
    <motion.section
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="space-y-4"
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="rounded-xl border border-white/[0.08] bg-[#0F1012] p-5">
          <span className="font-mono text-[11px] uppercase tracking-wider text-[#8A8F98]">
            Uniqueness Score
          </span>
          <div className="mt-2 flex items-baseline gap-1">
            <span className="font-mono text-3xl font-semibold tabular-nums text-[#F7F8F8]">
              {Math.round(report.uniqueness_score ?? 0)}
            </span>
            <span className="font-mono text-xs text-[#8A8F98]">/100</span>
          </div>
          <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
            <div
              className="h-full rounded-full bg-[#F59E0B]"
              style={{ width: `${Math.round(report.uniqueness_score ?? 0)}%` }}
            />
          </div>
        </div>

        <div className="rounded-xl border border-white/[0.08] bg-[#0F1012] p-5">
          <span className="font-mono text-[11px] uppercase tracking-wider text-[#8A8F98]">
            UX Quality Score
          </span>
          <div className="mt-2 flex items-baseline gap-1">
            <span className="font-mono text-3xl font-semibold tabular-nums text-[#F7F8F8]">
              {Math.round(report.ux_quality_score ?? 0)}
            </span>
            <span className="font-mono text-xs text-[#8A8F98]">/100</span>
          </div>
          <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
            <div
              className="h-full rounded-full bg-[#10B981]"
              style={{ width: `${Math.round(report.ux_quality_score ?? 0)}%` }}
            />
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-white/[0.08] bg-[#0F1012] p-5">
        <h3 className="text-xs font-medium uppercase tracking-wider text-[#8A8F98]">
          Executive Summary
        </h3>
        <p className="mt-2 text-sm leading-relaxed text-[#F7F8F8]/90">
          {report.summary}
        </p>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="rounded-xl border border-white/[0.08] bg-[#0F1012] p-5">
          <div className="flex items-center gap-2 text-xs font-medium text-[#F7F8F8]">
            <LayoutGrid className="h-3.5 w-3.5 text-[#F59E0B]" />
            Template Similarity
          </div>
          <ul className="mt-3 space-y-2.5 text-xs leading-relaxed text-[#8A8F98]">
            {report.template_similarity_notes.map((note, idx) => (
              <li key={idx} className="flex gap-2">
                <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-[#F59E0B]" />
                <span>{note}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="rounded-xl border border-white/[0.08] bg-[#0F1012] p-5">
          <div className="flex items-center gap-2 text-xs font-medium text-[#F7F8F8]">
            <Layers className="h-3.5 w-3.5 text-[#10B981]" />
            UX Observations
          </div>
          <ul className="mt-3 space-y-2.5 text-xs leading-relaxed text-[#8A8F98]">
            {report.ux_observations.map((note, idx) => (
              <li key={idx} className="flex gap-2">
                <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-[#10B981]" />
                <span>{note}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="rounded-xl border border-white/[0.08] bg-[#0F1012] p-5">
          <div className="flex items-center gap-2 text-xs font-medium text-[#F7F8F8]">
            <Compass className="h-3.5 w-3.5 text-[#5E6AD2]" />
            Differentiation Actions
          </div>
          <ul className="mt-3 space-y-2.5 text-xs leading-relaxed text-[#8A8F98]">
            {report.differentiation_recommendations.map((note, idx) => (
              <li key={idx} className="flex gap-2">
                <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-[#5E6AD2]" />
                <span>{note}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </motion.section>
  );
}
