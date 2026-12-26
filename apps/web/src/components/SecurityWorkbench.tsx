"use client";

import { motion } from "framer-motion";
import { CheckCircle2, ChevronRight } from "lucide-react";
import { FindingInspector } from "@/components/FindingInspector";
import { SpotlightSurface } from "@/components/SpotlightSurface";
import {
  CATEGORY_LABELS,
  SEVERITY_STYLES,
  deriveFindingTitle,
  normalizeCategoryKey,
} from "@/lib/sampleScan";
import type { Finding, Severity } from "@/types/scan";

export type CategoryFilter =
  | "all"
  | "semantic_logic"
  | "static_analysis"
  | "supply_chain"
  | "infrastructure"
  | "http_posture"
  | "secret_exposure"
  | "exposed_endpoint";
export type SeverityFilter = "ALL" | Severity;

const CATEGORY_TABS: ReadonlyArray<{ id: CategoryFilter; label: string }> = [
  { id: "all", label: "All" },
  { id: "semantic_logic", label: "Logic Audit" },
  { id: "static_analysis", label: "Static Analysis" },
  { id: "supply_chain", label: "Supply Chain" },
  { id: "infrastructure", label: "Infrastructure" },
  { id: "secret_exposure", label: "Secrets" },
  { id: "http_posture", label: "HTTP Posture" },
  { id: "exposed_endpoint", label: "Endpoints" },
];

const SEVERITY_OPTIONS: ReadonlyArray<SeverityFilter> = [
  "ALL",
  "CRITICAL",
  "HIGH",
  "MEDIUM",
  "LOW",
];

interface SecurityWorkbenchProps {
  allFindings: Finding[];
  filteredFindings: Finding[];
  activeFindingId: string | null;
  onSelectFinding: (findingId: string) => void;
  categoryFilter: CategoryFilter;
  onCategoryChange: (filter: CategoryFilter) => void;
  severityFilter: SeverityFilter;
  onSeverityChange: (filter: SeverityFilter) => void;
  copiedFindingId: string | null;
  onCopyFixPrompt: (finding: Finding) => void;
}

export function SecurityWorkbench({
  allFindings,
  filteredFindings,
  activeFindingId,
  onSelectFinding,
  categoryFilter,
  onCategoryChange,
  severityFilter,
  onSeverityChange,
  copiedFindingId,
  onCopyFixPrompt,
}: SecurityWorkbenchProps) {
  const categoryCounts: Record<CategoryFilter, number> = {
    all: allFindings.length,
    semantic_logic: 0,
    static_analysis: 0,
    supply_chain: 0,
    infrastructure: 0,
    http_posture: 0,
    secret_exposure: 0,
    exposed_endpoint: 0,
  };
  for (const item of allFindings) {
    const key = normalizeCategoryKey(item.category);
    if (key === "semantic_logic") categoryCounts.semantic_logic += 1;
    if (key === "static_analysis") categoryCounts.static_analysis += 1;
    if (key === "supply_chain") categoryCounts.supply_chain += 1;
    if (key === "infrastructure") categoryCounts.infrastructure += 1;
    if (key === "http_posture") categoryCounts.http_posture += 1;
    if (key === "secret_exposure") categoryCounts.secret_exposure += 1;
    if (key === "exposed_endpoint") categoryCounts.exposed_endpoint += 1;
  }

  const severityCounts: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
  for (const item of allFindings) {
    severityCounts[item.severity] += 1;
  }

  const nonZeroCategories = CATEGORY_TABS.filter(
    (tab) => tab.id !== "all" && categoryCounts[tab.id] > 0
  );
  const showCategoryTabs = nonZeroCategories.length > 1;
  const visibleCategoryTabs = showCategoryTabs
    ? [CATEGORY_TABS[0], ...nonZeroCategories]
    : [];

  const nonZeroSeverities = SEVERITY_OPTIONS.filter(
    (sev) => sev !== "ALL" && severityCounts[sev] > 0
  );
  const showSeverityFilters =
    allFindings.length > 2 && nonZeroSeverities.length > 1;
  const visibleSeverityOptions = showSeverityFilters
    ? (["ALL", ...nonZeroSeverities] as SeverityFilter[])
    : [];

  const activeFinding =
    filteredFindings.find((f) => f.finding_id === activeFindingId) ??
    filteredFindings[0] ??
    null;

  if (allFindings.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center rounded-xl border border-white/[0.08] bg-[#0F1012] px-6 py-14 text-center">
        <CheckCircle2 className="h-8 w-8 text-[#10B981]" />
        <h3 className="mt-3 text-sm font-semibold text-[#F7F8F8]">
          All checks passed
        </h3>
        <p className="mt-1 max-w-md text-xs text-[#8A8F98]">
          No security posture issues, bundled JS secrets, or public file
          exposures were detected for this target.
        </p>
      </div>
    );
  }

  return (
    <section className="space-y-3">
      {showCategoryTabs || showSeverityFilters ? (
        <div className="flex flex-col gap-2 border-b border-white/[0.06] sm:flex-row sm:items-center sm:justify-between">
          {showCategoryTabs ? (
            <div className="flex flex-wrap items-center gap-4">
              {visibleCategoryTabs.map((tab) => {
                const isSelected = categoryFilter === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => onCategoryChange(tab.id)}
                    className={`-mb-px inline-flex items-center gap-1.5 border-b-2 pb-2 text-xs font-medium transition-colors duration-150 ${
                      isSelected
                        ? "border-[#F7F8F8] text-[#F7F8F8]"
                        : "border-transparent text-zinc-400 hover:text-[#F7F8F8]"
                    }`}
                  >
                    <span>{tab.label}</span>
                    <span
                      className={`font-mono text-[10px] tabular-nums ${
                        isSelected ? "text-zinc-300" : "text-zinc-500"
                      }`}
                    >
                      {categoryCounts[tab.id]}
                    </span>
                  </button>
                );
              })}
            </div>
          ) : (
            <div />
          )}

          {showSeverityFilters ? (
            <div className="flex flex-wrap items-center gap-3 pb-1.5 sm:pb-0">
              {visibleSeverityOptions.map((sev) => {
                const isSelected = severityFilter === sev;
                return (
                  <button
                    key={sev}
                    type="button"
                    onClick={() => onSeverityChange(sev)}
                    className={`-mb-px border-b-2 pb-2 font-mono text-[10px] font-medium tracking-wide transition-colors duration-150 ${
                      isSelected
                        ? "border-[#F7F8F8] text-[#F7F8F8]"
                        : "border-transparent text-zinc-500 hover:text-zinc-300"
                    }`}
                  >
                    {sev}
                  </button>
                );
              })}
            </div>
          ) : null}
        </div>
      ) : null}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(300px,380px)_minmax(0,1fr)] lg:items-start">
        <motion.div
          initial="hidden"
          animate="visible"
          variants={{
            hidden: {},
            visible: { transition: { staggerChildren: 0.035 } },
          }}
          className="space-y-1.5"
        >
          {filteredFindings.length === 0 ? (
            <div className="rounded-xl border border-white/[0.08] bg-[#0F1012] p-6 text-center text-xs text-[#8A8F98]">
              No findings match the active filters.
            </div>
          ) : (
            filteredFindings.map((finding) => {
              const isSelected = activeFinding?.finding_id === finding.finding_id;
              const sevStyle = SEVERITY_STYLES[finding.severity];
              const title = deriveFindingTitle(finding);
              const categoryLabel =
                CATEGORY_LABELS[finding.category] ?? finding.category;
              const isCodeFile = !/^https?:\/\//i.test(finding.source_file);

              return (
                <motion.div
                  key={finding.finding_id}
                  variants={{
                    hidden: { opacity: 0, y: 8 },
                    visible: {
                      opacity: 1,
                      y: 0,
                      transition: { duration: 0.2, ease: "easeOut" },
                    },
                  }}
                >
                  <SpotlightSurface
                    active={isSelected}
                    spotlightSize={220}
                    className={`rounded-xl border transition-colors duration-150 ${
                      isSelected
                        ? "border-[#5E6AD2]/50 bg-[#15171A]"
                        : "border-white/[0.08] bg-[#0F1012] hover:border-white/[0.16]"
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => onSelectFinding(finding.finding_id)}
                      className="flex w-full items-start justify-between gap-3 p-3 text-left"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span
                            className={`h-2 w-2 shrink-0 rounded-full ${sevStyle.dot}`}
                          />
                          <span className="truncate text-xs font-medium text-[#F7F8F8]">
                            {title}
                          </span>
                        </div>

                        <div className="mt-1.5 flex items-center gap-1.5 font-mono text-[10px] text-[#8A8F98]">
                          {finding.cwe ? (
                            <>
                              <span className="shrink-0 tabular-nums text-[#F7F8F8]/75">
                                {finding.cwe}
                              </span>
                              <span aria-hidden="true">·</span>
                            </>
                          ) : null}
                          {isCodeFile ? (
                            <span className="truncate text-[#8A8F98]">
                              {finding.source_file}:{finding.line_range.start}
                            </span>
                          ) : (
                            <span className="truncate">{categoryLabel}</span>
                          )}
                        </div>
                      </div>

                      <ChevronRight
                        className={`mt-0.5 h-3.5 w-3.5 shrink-0 transition-transform duration-150 ${
                          isSelected
                            ? "translate-x-0.5 text-[#F7F8F8]"
                            : "text-[#8A8F98]/50"
                        }`}
                      />
                    </button>
                  </SpotlightSurface>
                </motion.div>
              );
            })
          )}
        </motion.div>

        <div className="min-w-0 lg:sticky lg:top-16">
          <FindingInspector
            finding={activeFinding}
            copiedFindingId={copiedFindingId}
            onCopyFixPrompt={onCopyFixPrompt}
          />
        </div>
      </div>
    </section>
  );
}
