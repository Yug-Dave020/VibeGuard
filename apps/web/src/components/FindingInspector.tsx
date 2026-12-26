"use client";

import { AnimatePresence, motion } from "framer-motion";
import { Check, Copy, FileCode2, ShieldAlert, Wrench } from "lucide-react";
import {
  CATEGORY_LABELS,
  SEVERITY_STYLES,
  deriveAttackScenario,
  deriveFindingTitle,
  parseEvidenceSnippet,
} from "@/lib/sampleScan";
import type { Finding } from "@/types/scan";

interface FindingInspectorProps {
  finding: Finding | null;
  copiedFindingId: string | null;
  onCopyFixPrompt: (finding: Finding) => void;
}

export function FindingInspector({
  finding,
  copiedFindingId,
  onCopyFixPrompt,
}: FindingInspectorProps) {
  if (!finding) {
    return (
      <div className="flex min-h-[360px] flex-col items-center justify-center rounded-xl border border-white/[0.08] bg-[#0F1012] p-8 text-center">
        <p className="text-sm font-medium text-[#F7F8F8]">
          No finding selected
        </p>
        <p className="mt-1 text-xs text-[#8A8F98]">
          Select a finding from the list or press{" "}
          <kbd className="rounded border border-white/[0.1] bg-[#15171A] px-1 font-mono text-[#F7F8F8]">
            j
          </kbd>{" "}
          /{" "}
          <kbd className="rounded border border-white/[0.1] bg-[#15171A] px-1 font-mono text-[#F7F8F8]">
            k
          </kbd>{" "}
          to inspect details.
        </p>
      </div>
    );
  }

  const isCopied = copiedFindingId === finding.finding_id;
  const sevStyle = SEVERITY_STYLES[finding.severity];
  const title = deriveFindingTitle(finding);
  const attackScenario = deriveAttackScenario(finding);
  const categoryLabel =
    CATEGORY_LABELS[finding.category] ?? finding.category;
  const parsedEvidence = parseEvidenceSnippet(finding.evidence);

  // Hide synthetic line numbers for Live URL findings (only meaningful on Mode B repo files).
  const isLiveUrlSource = /^https?:\/\//i.test(finding.source_file);
  const showLineBadge = !isLiveUrlSource && finding.line_range.start >= 1;

  return (
    <div className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#0F1012]">
      <AnimatePresence mode="wait">
        <motion.div
          key={finding.finding_id}
          initial={{ opacity: 0, y: 4 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -4 }}
          transition={{ duration: 0.16, ease: "easeOut" }}
          className="flex flex-col divide-y divide-white/[0.06]"
        >
          <div className="p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 text-[11px]">
                <span
                  className={`inline-flex items-center gap-1.5 font-mono font-medium uppercase tracking-wide ${sevStyle.text}`}
                >
                  <span className={`h-1.5 w-1.5 rounded-full ${sevStyle.dot}`} />
                  {finding.severity}
                </span>
                {finding.cwe ? (
                  <>
                    <span aria-hidden="true" className="text-zinc-600">
                      ·
                    </span>
                    <span className="font-mono tabular-nums text-zinc-400">
                      {finding.cwe}
                    </span>
                  </>
                ) : null}
                <span aria-hidden="true" className="text-zinc-600">
                  ·
                </span>
                <span className="text-zinc-500">{categoryLabel}</span>
              </div>

              {showLineBadge ? (
                <span className="font-mono text-[11px] tabular-nums text-zinc-400">
                  L{finding.line_range.start}
                  {finding.line_range.end !== finding.line_range.start
                    ? `–${finding.line_range.end}`
                    : ""}
                </span>
              ) : null}
            </div>

            <h3 className="mt-3 text-base font-semibold tracking-tight text-[#F7F8F8]">
              {title}
            </h3>

            <div className="vg-scroll mt-2 flex items-center gap-1.5 overflow-x-auto whitespace-nowrap pb-1 font-mono text-xs text-[#8A8F98]">
              <FileCode2 className="h-3.5 w-3.5 shrink-0 text-[#8A8F98]" />
              <span>{finding.source_file}</span>
            </div>
          </div>

          <div className="p-5">
            <h4 className="text-[11px] font-medium uppercase tracking-wider text-[#8A8F98]">
              {parsedEvidence.codeLines.length > 0
                ? "Code Context & Evidence"
                : "Evidence & Observed Artifact"}
            </h4>

            {parsedEvidence.codeLines.length > 0 ? (
              <div className="mt-2 space-y-2.5">
                <p className="text-xs leading-relaxed text-[#F7F8F8]/90">
                  {parsedEvidence.summaryLine}
                </p>
                <div className="vg-scroll overflow-x-auto rounded-lg border border-white/[0.08] bg-[#08090A] py-2 font-mono text-xs">
                  {parsedEvidence.codeLines.map((row) => (
                    <div
                      key={`${row.lineNo}-${row.code}`}
                      className={`flex min-w-max whitespace-pre px-3 py-0.5 ${
                        row.highlighted
                          ? "border-l-2 border-[#EF4444] bg-[#EF4444]/10 text-[#F7F8F8]"
                          : "border-l-2 border-transparent text-[#8A8F98]"
                      }`}
                    >
                      <span className="mr-4 w-8 shrink-0 select-none text-right tabular-nums text-[#8A8F98]/60">
                        {row.lineNo}
                      </span>
                      <span>{row.code || " "}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div className="vg-scroll mt-2 overflow-x-auto whitespace-nowrap rounded-lg border border-white/[0.08] bg-[#08090A] px-3.5 py-3 font-mono text-xs text-[#F7F8F8]">
                {finding.evidence}
              </div>
            )}
          </div>

          <div className="grid gap-4 p-5 sm:grid-cols-2">
            <div className="min-w-0 rounded-lg border border-white/[0.06] bg-[#08090A]/80 p-3.5">
              <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#EF4444]">
                <ShieldAlert className="h-3.5 w-3.5" />
                Attack Scenario
              </div>
              <p className="mt-2 whitespace-pre-line break-words text-xs leading-relaxed text-[#8A8F98]">
                {attackScenario}
              </p>
            </div>

            <div className="min-w-0 rounded-lg border border-white/[0.06] bg-[#08090A]/80 p-3.5">
              <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#10B981]">
                <Wrench className="h-3.5 w-3.5" />
                Remediation Strategy
              </div>
              <p className="mt-2 break-words text-xs leading-relaxed text-[#8A8F98]">
                {finding.remediation_strategy}
              </p>
            </div>
          </div>

          <div className="p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <h4 className="text-[11px] font-medium uppercase tracking-wider text-[#8A8F98]">
                  AI Assistant Fix Prompt
                </h4>
                <span className="font-mono text-[10px] text-[#8A8F98]/60">
                  Cursor · Lovable · Bolt · Claude
                </span>
              </div>

              <button
                type="button"
                onClick={() => onCopyFixPrompt(finding)}
                className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors duration-150 ${
                  isCopied
                    ? "border-[#10B981]/40 bg-[#10B981]/10 text-[#10B981]"
                    : "border-[#5E6AD2]/50 bg-[#5E6AD2] text-[#F7F8F8] hover:bg-[#6B77E0]"
                }`}
              >
                <AnimatePresence mode="wait" initial={false}>
                  {isCopied ? (
                    <motion.span
                      key="copied"
                      initial={{ scale: 0.7, opacity: 0 }}
                      animate={{ scale: 1, opacity: 1 }}
                      exit={{ scale: 0.7, opacity: 0 }}
                      transition={{ duration: 0.15 }}
                      className="inline-flex items-center gap-1.5"
                    >
                      <Check className="h-3.5 w-3.5 stroke-[2.5]" />
                      Copied
                    </motion.span>
                  ) : (
                    <motion.span
                      key="copy"
                      initial={{ scale: 0.85, opacity: 0 }}
                      animate={{ scale: 1, opacity: 1 }}
                      exit={{ scale: 0.85, opacity: 0 }}
                      transition={{ duration: 0.15 }}
                      className="inline-flex items-center gap-1.5"
                    >
                      <Copy className="h-3.5 w-3.5" />
                      Copy Fix Prompt
                      <kbd className="rounded border border-white/20 bg-black/20 px-1 py-0.5 font-mono text-[10px]">
                        c
                      </kbd>
                    </motion.span>
                  )}
                </AnimatePresence>
              </button>
            </div>

            <div className="mt-2.5 rounded-lg border border-white/[0.08] bg-[#08090A] p-3.5 font-mono text-xs leading-relaxed text-[#F7F8F8]/90">
              {finding.fix_prompt}
            </div>
          </div>
        </motion.div>
      </AnimatePresence>
    </div>
  );
}
