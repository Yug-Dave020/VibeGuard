"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { ArrowLeft, Shield } from "lucide-react";
import { GitHubAuthControl } from "@/components/GitHubAuthControl";
import { ProductReportView } from "@/components/ProductReportView";
import {
  SecurityWorkbench,
  type CategoryFilter,
  type SeverityFilter,
} from "@/components/SecurityWorkbench";
import { TelemetryStrip } from "@/components/TelemetryStrip";
import type { ActiveReportTab } from "@/components/TopNav";
import { normalizeCategoryKey } from "@/lib/sampleScan";
import type { Finding, ScanReport } from "@/types/scan";

interface SavedScanReportViewProps {
  report: ScanReport;
}

function computeLatencyMs(report: ScanReport): number | null {
  if (!report.created_at || !report.completed_at) return null;
  const start = Date.parse(report.created_at);
  const end = Date.parse(report.completed_at);
  if (Number.isNaN(start) || Number.isNaN(end) || end < start) return null;
  return end - start;
}

export function SavedScanReportView({ report }: SavedScanReportViewProps) {
  const [activeTab, setActiveTab] = useState<ActiveReportTab>("security");
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>("all");
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("ALL");
  const [activeFindingId, setActiveFindingId] = useState<string | null>(
    report.security_audit.findings[0]?.finding_id ?? null
  );
  const [copiedFindingId, setCopiedFindingId] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const filteredFindings = useMemo(() => {
    return report.security_audit.findings.filter((finding) => {
      const matchesCategory =
        categoryFilter === "all" ||
        normalizeCategoryKey(finding.category) === categoryFilter;
      const matchesSeverity =
        severityFilter === "ALL" || finding.severity === severityFilter;
      return matchesCategory && matchesSeverity;
    });
  }, [report, categoryFilter, severityFilter]);

  useEffect(() => {
    if (filteredFindings.length === 0) {
      setActiveFindingId(null);
      return;
    }
    const visible = filteredFindings.some(
      (item) => item.finding_id === activeFindingId
    );
    if (!visible) {
      setActiveFindingId(filteredFindings[0].finding_id);
    }
  }, [filteredFindings, activeFindingId]);

  const handleCopyFixPrompt = useCallback(async (finding: Finding) => {
    try {
      await navigator.clipboard.writeText(finding.fix_prompt);
      setCopiedFindingId(finding.finding_id);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedFindingId(null);
      }, 1800);
    } catch {
      setCopiedFindingId(null);
    }
  }, []);

  const latencyMs = useMemo(() => computeLatencyMs(report), [report]);
  const hasProductReport = report.product_uniqueness_report !== null;

  return (
    <main className="min-h-screen bg-[#08090A] text-[#F7F8F8]">
      <header className="sticky top-0 z-40 h-12 w-full border-b border-white/[0.08] bg-[#08090A]">
        <div className="mx-auto flex h-full max-w-6xl items-center justify-between gap-3 px-4 sm:px-6">
          <div className="flex items-center gap-3">
            <Link
              href="/"
              className="flex items-center gap-2 text-sm font-semibold tracking-tight text-[#F7F8F8]"
            >
              <span className="flex h-6 w-6 items-center justify-center rounded-md border border-white/[0.12] bg-[#15171A] text-[#F7F8F8]">
                <Shield className="h-3.5 w-3.5 stroke-[2]" />
              </span>
              <span className="hidden sm:inline">VibeGuard</span>
            </Link>

            <span aria-hidden="true" className="text-zinc-700">
              /
            </span>

            <Link
              href="/scans"
              className="inline-flex items-center gap-1.5 text-xs font-medium text-zinc-400 transition-colors hover:text-zinc-100"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              <span>My Scans</span>
            </Link>
          </div>

          <div
            role="tablist"
            aria-label="Report views"
            className="flex items-center rounded-md border border-zinc-800 bg-[#0F1012] p-0.5"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "security"}
              onClick={() => setActiveTab("security")}
              className={`rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                activeTab === "security"
                  ? "bg-zinc-800 text-zinc-100"
                  : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              Security Audit ({report.security_audit.findings.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "product"}
              onClick={() => setActiveTab("product")}
              className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                activeTab === "product"
                  ? "bg-zinc-800 text-zinc-100"
                  : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              <span>Product &amp; Uniqueness</span>
              {hasProductReport ? (
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              ) : null}
            </button>
          </div>

          <GitHubAuthControl />
        </div>
      </header>

      <div className="mx-auto max-w-6xl space-y-5 px-4 py-8 sm:px-6">
        {activeTab === "security" ? (
          <>
            <TelemetryStrip
              report={report}
              latencyMs={latencyMs}
              isSample={false}
            />
            <SecurityWorkbench
              allFindings={report.security_audit.findings}
              filteredFindings={filteredFindings}
              activeFindingId={activeFindingId}
              onSelectFinding={setActiveFindingId}
              categoryFilter={categoryFilter}
              onCategoryChange={setCategoryFilter}
              severityFilter={severityFilter}
              onSeverityChange={setSeverityFilter}
              copiedFindingId={copiedFindingId}
              onCopyFixPrompt={handleCopyFixPrompt}
            />
          </>
        ) : (
          <ProductReportView
            report={report.product_uniqueness_report}
            target={report.target}
            hasScan
            onRunSample={() => {
              window.location.href = "/";
            }}
          />
        )}
      </div>
    </main>
  );
}
