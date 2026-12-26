"use client";

import { motion } from "framer-motion";
import { Command, Shield } from "lucide-react";
import { GitHubAuthControl } from "@/components/GitHubAuthControl";

export type ActiveReportTab = "security" | "product";

interface TopNavProps {
  activeTab: ActiveReportTab;
  onTabChange: (tab: ActiveReportTab) => void;
  findingCount: number | null;
  hasProductReport: boolean;
  onOpenPalette: () => void;
}

const TABS: ReadonlyArray<{ id: ActiveReportTab; label: string }> = [
  { id: "security", label: "Security Audit" },
  { id: "product", label: "Product & Uniqueness Report" },
];

export function TopNav({
  activeTab,
  onTabChange,
  findingCount,
  hasProductReport,
  onOpenPalette,
}: TopNavProps) {
  return (
    <header className="sticky top-0 z-40 h-12 w-full border-b border-white/[0.08] bg-[#08090A]/80 backdrop-blur-md">
      <div className="mx-auto flex h-full max-w-6xl items-center justify-between gap-3 px-4 sm:px-6">
        <div className="flex shrink-0 items-center gap-2">
          <span className="flex h-6 w-6 items-center justify-center rounded-md border border-white/[0.12] bg-[#15171A] text-[#F7F8F8]">
            <Shield className="h-3.5 w-3.5 stroke-[2]" />
          </span>
          <span className="text-sm font-semibold tracking-tight text-[#F7F8F8]">
            VibeGuard
          </span>
        </div>

        <div
          role="tablist"
          aria-label="Report views"
          className="flex items-center rounded-lg border border-white/[0.08] bg-[#0F1012] p-0.5"
        >
          {TABS.map((tab) => {
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                id={`report-tab-${tab.id}`}
                role="tab"
                type="button"
                aria-selected={isActive}
                aria-controls={`report-panel-${tab.id}`}
                tabIndex={isActive ? 0 : -1}
                onClick={() => onTabChange(tab.id)}
                className={`relative rounded-md px-3 py-1 text-xs font-medium transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#5E6AD2] ${
                  isActive
                    ? "text-[#F7F8F8]"
                    : "text-[#8A8F98] hover:text-[#F7F8F8]"
                }`}
              >
                {isActive ? (
                  <motion.span
                    layoutId="top-nav-tab-pill"
                    transition={{ type: "spring", stiffness: 420, damping: 32 }}
                    className="absolute inset-0 rounded-md border border-white/[0.1] bg-[#15171A]"
                  />
                ) : null}
                <span className="relative z-10 flex items-center gap-1.5 whitespace-nowrap">
                  <span>{tab.label}</span>
                  {tab.id === "security" && findingCount !== null ? (
                    <span className="rounded bg-white/[0.06] px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-[#8A8F98]">
                      {findingCount}
                    </span>
                  ) : null}
                  {tab.id === "product" && hasProductReport ? (
                    <span
                      aria-hidden="true"
                      className="h-1.5 w-1.5 rounded-full bg-[#10B981]"
                    />
                  ) : null}
                </span>
              </button>
            );
          })}
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <button
            type="button"
            onClick={onOpenPalette}
            className="hidden shrink-0 items-center gap-1.5 rounded-md border border-white/[0.08] bg-[#0F1012] px-2 py-1 text-xs text-[#8A8F98] transition-colors duration-150 hover:border-white/[0.16] hover:text-[#F7F8F8] sm:inline-flex"
          >
            <Command className="h-3 w-3" />
            <span className="font-mono text-[11px] tabular-nums">K</span>
          </button>

          <GitHubAuthControl />
        </div>
      </div>
    </header>
  );
}
