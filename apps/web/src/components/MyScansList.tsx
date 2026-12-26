"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { ChevronRight, History, Plus, RefreshCw } from "lucide-react";
import type { ScanHistoryItem } from "@/app/api/scans/me/route";

interface MyScansListProps {
  username: string;
}

function formatModeLabel(mode: string): string {
  switch (mode.toLowerCase()) {
    case "url":
      return "URL";
    case "repo":
      return "REPO";
    case "zip":
      return "ZIP";
    default:
      return mode.toUpperCase();
  }
}

function statusStyle(status: string): { dot: string; text: string } {
  switch (status.toUpperCase()) {
    case "COMPLETED":
      return { dot: "bg-emerald-500", text: "text-emerald-400" };
    case "FAILED":
      return { dot: "bg-red-500", text: "text-red-400" };
    default:
      return { dot: "bg-zinc-400", text: "text-zinc-400" };
  }
}

function scoreColorClass(score: number | null): string {
  if (score === null) return "text-zinc-500";
  if (score >= 80) return "text-emerald-400";
  if (score >= 55) return "text-amber-400";
  return "text-red-400";
}

function formatScanDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function MyScansList({ username }: MyScansListProps) {
  const [scans, setScans] = useState<ScanHistoryItem[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadScans = useCallback(async () => {
    setIsLoading(true);
    setError(null);
    try {
      const response = await fetch("/api/scans/me", { cache: "no-store" });
      const data: unknown = await response.json().catch(() => null);
      if (!response.ok) {
        const message =
          data &&
          typeof data === "object" &&
          "error" in data &&
          typeof (data as { error: unknown }).error === "string"
            ? (data as { error: string }).error
            : `Failed to load scan history (HTTP ${response.status}).`;
        setError(message);
        return;
      }
      setScans(Array.isArray(data) ? (data as ScanHistoryItem[]) : []);
    } catch {
      setError("Network error while loading your scan history.");
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadScans();
  }, [loadScans]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#F7F8F8]">
            My Scans
          </h1>
          <p className="mt-0.5 text-xs text-zinc-400">
            Persistent scan history for{" "}
            <span className="font-mono text-zinc-200">@{username}</span>
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void loadScans()}
            disabled={isLoading}
            className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-transparent px-2.5 py-1.5 text-xs font-medium text-zinc-300 transition-colors hover:bg-zinc-900 hover:text-zinc-100 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${isLoading ? "animate-spin" : ""}`}
            />
            <span>Refresh</span>
          </button>

          <Link
            href="/"
            className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-transparent px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:bg-zinc-900 hover:text-zinc-100"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>New Scan</span>
          </Link>
        </div>
      </div>

      {isLoading ? (
        <div
          role="status"
          aria-label="Loading scan history"
          className="overflow-hidden rounded-xl border border-zinc-800 bg-[#0F1012] divide-y divide-zinc-800"
        >
          {[0, 1, 2, 3].map((row) => (
            <div
              key={row}
              className="flex items-center justify-between gap-4 px-4 py-3.5"
            >
              <div className="h-3.5 w-64 animate-pulse rounded bg-zinc-800/80" />
              <div className="flex items-center gap-4">
                <div className="h-3.5 w-12 animate-pulse rounded bg-zinc-800/60" />
                <div className="h-3.5 w-16 animate-pulse rounded bg-zinc-800/60" />
                <div className="h-3.5 w-20 animate-pulse rounded bg-zinc-800/60" />
              </div>
            </div>
          ))}
        </div>
      ) : error ? (
        <div
          role="alert"
          className="flex flex-col items-start justify-between gap-3 rounded-xl border border-red-900/50 border-l-2 border-l-red-500 bg-red-950/30 p-4 text-xs text-red-300 sm:flex-row sm:items-center"
        >
          <span>{error}</span>
          <button
            type="button"
            onClick={() => void loadScans()}
            className="shrink-0 rounded-md border border-zinc-800 bg-transparent px-2.5 py-1 text-xs text-zinc-200 transition-colors hover:bg-zinc-900"
          >
            Retry
          </button>
        </div>
      ) : scans.length === 0 ? (
        <div className="rounded-xl border border-zinc-800 bg-[#0F1012] p-10 text-center">
          <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-md border border-zinc-800 bg-[#08090A] text-zinc-400">
            <History className="h-4 w-4" />
          </div>
          <h2 className="mt-4 text-sm font-semibold text-[#F7F8F8]">
            No saved scans yet
          </h2>
          <p className="mx-auto mt-1.5 max-w-md text-xs leading-relaxed text-zinc-400">
            Run a live URL, GitHub repository, or ZIP archive scan while signed
            in and your full security and product reports will appear here.
          </p>
          <div className="mt-5">
            <Link
              href="/"
              className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-transparent px-3.5 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:bg-zinc-900 hover:text-zinc-100"
            >
              Run a New Scan
            </Link>
          </div>
        </div>
      ) : (
        <div className="overflow-hidden rounded-xl border border-zinc-800 bg-[#0F1012]">
          <div className="hidden grid-cols-[minmax(0,1fr)_72px_116px_104px_132px_20px] items-center gap-3 border-b border-zinc-800 bg-[#08090A]/80 px-4 py-2.5 font-mono text-[10px] uppercase tracking-wider text-zinc-500 md:grid">
            <span>Target</span>
            <span>Mode</span>
            <span>Status</span>
            <span>Score</span>
            <span className="text-right">Date</span>
            <span />
          </div>

          <ul className="divide-y divide-zinc-800/80">
            {scans.map((scan) => {
              const st = statusStyle(scan.status);
              const roundedScore =
                scan.score !== null ? Math.round(scan.score) : null;

              return (
                <li key={scan.id}>
                  <Link
                    href={`/scans/${encodeURIComponent(scan.id)}`}
                    className="group grid grid-cols-1 gap-2 px-4 py-3 transition-colors hover:bg-zinc-900/60 md:grid-cols-[minmax(0,1fr)_72px_116px_104px_132px_20px] md:items-center md:gap-3"
                  >
                    <div className="min-w-0">
                      <p className="truncate font-mono text-xs text-zinc-100 group-hover:text-white">
                        {scan.target}
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 md:contents">
                      <span className="font-mono text-[11px] text-zinc-400">
                        {formatModeLabel(scan.mode)}
                      </span>

                      <span
                        className={`inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wide ${st.text}`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${st.dot}`}
                        />
                        {scan.status}
                      </span>

                      <span
                        className={`font-mono text-xs font-medium tabular-nums ${scoreColorClass(
                          roundedScore
                        )}`}
                      >
                        {roundedScore !== null ? (
                          <>
                            {scan.grade ? `${scan.grade} · ` : ""}
                            {roundedScore}
                            <span className="text-zinc-500">/100</span>
                          </>
                        ) : (
                          "—"
                        )}
                      </span>

                      <span className="font-mono text-[11px] tabular-nums text-zinc-500 md:text-right">
                        {formatScanDate(scan.created_at)}
                      </span>

                      <ChevronRight className="hidden h-3.5 w-3.5 text-zinc-600 transition-transform group-hover:translate-x-0.5 group-hover:text-zinc-300 md:block" />
                    </div>
                  </Link>
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </div>
  );
}
