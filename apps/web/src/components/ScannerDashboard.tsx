"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { AlertCircle } from "lucide-react";
import { useSession } from "next-auth/react";
import { CommandBar, type ScanInputMode } from "@/components/CommandBar";
import {
  CommandPalette,
  type PaletteAction,
} from "@/components/CommandPalette";
import { LiveScanStepper } from "@/components/LiveScanStepper";
import { ProductReportView } from "@/components/ProductReportView";
import {
  SecurityWorkbench,
  type CategoryFilter,
  type SeverityFilter,
} from "@/components/SecurityWorkbench";
import { TelemetryStrip } from "@/components/TelemetryStrip";
import { TopNav, type ActiveReportTab } from "@/components/TopNav";
import {
  SAMPLE_SCAN_LATENCY_MS,
  SAMPLE_SCAN_REPORT,
  normalizeCategoryKey,
} from "@/lib/sampleScan";
import type {
  EnqueueScanResponse,
  Finding,
  ScanErrorEvent,
  ScanProgressEvent,
  ScanReport,
} from "@/types/scan";

interface ScannerDashboardProps {
  apiBaseUrl: string;
}

function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName.toLowerCase();
  return tag === "input" || tag === "textarea" || target.isContentEditable;
}

export function ScannerDashboard({ apiBaseUrl }: ScannerDashboardProps) {
  const { data: session } = useSession();
  const [activeTab, setActiveTab] = useState<ActiveReportTab>("security");
  const [scanMode, setScanMode] = useState<ScanInputMode>("url");
  const [activeStreamMode, setActiveStreamMode] =
    useState<ScanInputMode>("url");
  const [urlInput, setUrlInput] = useState("");
  const [repoUrlInput, setRepoUrlInput] = useState("");
  const [selectedArchive, setSelectedArchive] = useState<File | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [startedAtMs, setStartedAtMs] = useState<number | null>(null);
  const [latencyMs, setLatencyMs] = useState<number | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [events, setEvents] = useState<ScanProgressEvent[]>([]);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [isSampleReport, setIsSampleReport] = useState(false);

  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>("all");
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("ALL");
  const [activeFindingId, setActiveFindingId] = useState<string | null>(null);
  const [copiedFindingId, setCopiedFindingId] = useState<string | null>(null);
  const [paletteOpen, setPaletteOpen] = useState(false);

  const eventSourceRef = useRef<EventSource | null>(null);
  const urlInputRef = useRef<HTMLInputElement>(null);
  const copyTimerRef = useRef<number | null>(null);
  const scanStartRef = useRef<number | null>(null);

  const closeActiveStream = useCallback(() => {
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }
  }, []);

  useEffect(() => {
    return () => {
      closeActiveStream();
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, [closeActiveStream]);

  useEffect(() => {
    const rawScanId = new URLSearchParams(window.location.search)
      .get("scan")
      ?.trim();
    if (!rawScanId || !/^[A-Za-z0-9_-]{1,64}$/.test(rawScanId)) {
      return;
    }

    const controller = new AbortController();
    let cancelled = false;

    async function loadDeepLinkedScan(scanId: string) {
      setErrorMessage(null);
      setIsSampleReport(false);
      try {
        const res = await fetch(
          `${apiBaseUrl}/api/scans/${encodeURIComponent(scanId)}`,
          { cache: "no-store", signal: controller.signal }
        );
        if (cancelled) return;

        if (!res.ok) {
          setErrorMessage(
            res.status === 404
              ? "Scan report not found or expired."
              : `Unable to load scan report (HTTP ${res.status}).`
          );
          return;
        }

        const payload = (await res.json()) as {
          status?: string;
          error?: string;
          report?: ScanReport;
        };
        if (cancelled) return;

        if (payload.report) {
          const loaded = payload.report;
          setReport(loaded);
          setActiveFindingId(
            loaded.security_audit.findings[0]?.finding_id ?? null
          );
          setCategoryFilter("all");
          setSeverityFilter("ALL");
          setActiveTab("security");

          if (loaded.created_at && loaded.completed_at) {
            const diff =
              Date.parse(loaded.completed_at) - Date.parse(loaded.created_at);
            if (!Number.isNaN(diff) && diff >= 0) {
              setLatencyMs(diff);
            }
          }

          if (
            loaded.target.startsWith("https://github.com/") ||
            loaded.target.startsWith("zip://")
          ) {
            setScanMode("repo");
            if (loaded.target.startsWith("https://github.com/")) {
              setRepoUrlInput(loaded.target);
            }
          } else {
            setScanMode("url");
            setUrlInput(loaded.target);
          }
        } else if (payload.status === "FAILED") {
          setErrorMessage(payload.error || "This scan failed.");
        }
      } catch (err) {
        if (
          cancelled ||
          (err instanceof DOMException && err.name === "AbortError")
        ) {
          return;
        }
        setErrorMessage("Unable to load the linked scan report.");
      }
    }

    void loadDeepLinkedScan(rawScanId);
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [apiBaseUrl]);

  const filteredFindings = useMemo(() => {
    if (!report) return [];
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
    const stillVisible = filteredFindings.some(
      (item) => item.finding_id === activeFindingId
    );
    if (!stillVisible) {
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

  const handleRunSample = useCallback(() => {
    closeActiveStream();
    setIsScanning(false);
    setErrorMessage(null);
    setEvents([]);
    setScanMode("url");
    setUrlInput(SAMPLE_SCAN_REPORT.target);
    setCategoryFilter("all");
    setSeverityFilter("ALL");
    setReport(SAMPLE_SCAN_REPORT);
    setIsSampleReport(true);
    setLatencyMs(SAMPLE_SCAN_LATENCY_MS);
    setActiveFindingId(
      SAMPLE_SCAN_REPORT.security_audit.findings[0]?.finding_id ?? null
    );
  }, [closeActiveStream]);

  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPaletteOpen((prev) => !prev);
        return;
      }

      if (paletteOpen || isEditableElement(event.target)) {
        return;
      }

      if (activeTab !== "security" || filteredFindings.length === 0) {
        return;
      }

      const key = event.key;
      const currentIdx = Math.max(
        0,
        filteredFindings.findIndex((f) => f.finding_id === activeFindingId)
      );

      if (key === "j" || key === "ArrowDown") {
        event.preventDefault();
        const next =
          filteredFindings[(currentIdx + 1) % filteredFindings.length];
        if (next) setActiveFindingId(next.finding_id);
      } else if (key === "k" || key === "ArrowUp") {
        event.preventDefault();
        const prev =
          filteredFindings[
            (currentIdx - 1 + filteredFindings.length) % filteredFindings.length
          ];
        if (prev) setActiveFindingId(prev.finding_id);
      } else if (key === "c") {
        const active = filteredFindings[currentIdx];
        if (active) {
          event.preventDefault();
          void handleCopyFixPrompt(active);
        }
      }
    }

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [
    paletteOpen,
    activeTab,
    filteredFindings,
    activeFindingId,
    handleCopyFixPrompt,
  ]);

  async function handleStartScan(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();

    const isSignedIn = Boolean(session?.user?.username);
    const urlEndpoint = isSignedIn
      ? "/api/scans/url"
      : `${apiBaseUrl}/api/scans/url`;
    const repoEndpoint = isSignedIn
      ? "/api/scans/repo"
      : `${apiBaseUrl}/api/scans/repo`;

    let responsePromise: Promise<Response>;

    if (scanMode === "url") {
      const trimmed = urlInput.trim();
      if (!trimmed) {
        setErrorMessage("Enter a public http:// or https:// URL to scan.");
        return;
      }
      const normalizedUrl = /^https?:\/\//i.test(trimmed)
        ? trimmed
        : `https://${trimmed}`;

      responsePromise = fetch(urlEndpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: normalizedUrl }),
      });
    } else {
      const trimmedRepo = repoUrlInput.trim();
      if (!selectedArchive && !trimmedRepo) {
        setErrorMessage(
          "Enter a public https://github.com/owner/repo URL or select a .zip archive."
        );
        return;
      }

      const formData = new FormData();
      if (selectedArchive) {
        formData.append("archive", selectedArchive);
      } else {
        formData.append("repo_url", trimmedRepo);
      }

      responsePromise = fetch(repoEndpoint, {
        method: "POST",
        body: formData,
      });
    }

    closeActiveStream();
    const now = Date.now();
    scanStartRef.current = now;
    setActiveStreamMode(scanMode);
    setStartedAtMs(now);
    setLatencyMs(null);
    setErrorMessage(null);
    setReport(null);
    setIsSampleReport(false);
    setEvents([]);
    setCategoryFilter("all");
    setSeverityFilter("ALL");
    setActiveFindingId(null);
    setActiveTab("security");
    setIsScanning(true);

    try {
      const response = await responsePromise;

      if (!response.ok) {
        const errPayload = (await response.json().catch(() => null)) as {
          detail?: string;
        } | null;
        throw new Error(
          errPayload?.detail ??
            `Scan request rejected (HTTP ${response.status}).`
        );
      }

      const data = (await response.json()) as EnqueueScanResponse;
      const source = new EventSource(`${apiBaseUrl}${data.stream_url}`);
      eventSourceRef.current = source;

      source.addEventListener("progress", (rawEvent) => {
        const payload = JSON.parse(
          (rawEvent as MessageEvent<string>).data
        ) as ScanProgressEvent;
        setEvents((prev) => [...prev, payload]);
      });

      source.addEventListener("complete", (rawEvent) => {
        const finalReport = JSON.parse(
          (rawEvent as MessageEvent<string>).data
        ) as ScanReport;
        setReport(finalReport);
        setActiveFindingId(
          finalReport.security_audit.findings[0]?.finding_id ?? null
        );
        if (scanStartRef.current !== null) {
          setLatencyMs(Date.now() - scanStartRef.current);
        }
        setIsScanning(false);
        closeActiveStream();
      });

      source.addEventListener("error", (rawEvent) => {
        const messageEvent = rawEvent as MessageEvent<string>;
        if (
          typeof messageEvent.data === "string" &&
          messageEvent.data.length > 0
        ) {
          try {
            const payload = JSON.parse(messageEvent.data) as ScanErrorEvent;
            setErrorMessage(payload.error || "Scan failed.");
          } catch {
            setErrorMessage("Scan failed while streaming results.");
          }
        } else {
          setErrorMessage("Lost connection to scan SSE stream.");
        }
        setIsScanning(false);
        closeActiveStream();
      });
    } catch (err) {
      const message =
        err instanceof Error ? err.message : "Failed to start security scan.";
      setErrorMessage(message);
      setIsScanning(false);
    }
  }

  const hasProductReport = Boolean(report?.product_uniqueness_report);

  const paletteActions: PaletteAction[] = useMemo(() => {
    const activeFinding = filteredFindings.find(
      (f) => f.finding_id === activeFindingId
    );
    const items: PaletteAction[] = [
      {
        id: "focus-url",
        label: "Focus target URL command bar",
        shortcut: "Enter",
        onSelect: () => {
          setScanMode("url");
          urlInputRef.current?.focus();
        },
      },
      {
        id: "sample-scan",
        label: "Load sample VibeGuard scan report",
        onSelect: handleRunSample,
      },
      {
        id: "tab-security",
        label: "Switch to Security Audit view",
        onSelect: () => setActiveTab("security"),
      },
      {
        id: "tab-product",
        label: "Switch to Product & Uniqueness Report",
        onSelect: () => setActiveTab("product"),
      },
    ];
    if (activeFinding) {
      items.push({
        id: "copy-fix",
        label: "Copy active finding AI Fix Prompt",
        shortcut: "c",
        onSelect: () => {
          void handleCopyFixPrompt(activeFinding);
        },
      });
    }
    if (categoryFilter !== "all" || severityFilter !== "ALL") {
      items.push({
        id: "reset-filters",
        label: "Reset finding category & severity filters",
        onSelect: () => {
          setCategoryFilter("all");
          setSeverityFilter("ALL");
        },
      });
    }
    return items;
  }, [
    filteredFindings,
    activeFindingId,
    categoryFilter,
    severityFilter,
    handleRunSample,
    handleCopyFixPrompt,
  ]);

  return (
    <div className="relative min-h-screen">
      <div
        aria-hidden="true"
        className="vg-dot-grid pointer-events-none fixed inset-0 opacity-60"
      />
      <div
        aria-hidden="true"
        className="vg-ambient-top pointer-events-none fixed inset-x-0 top-0 h-[420px]"
      />

      <TopNav
        activeTab={activeTab}
        onTabChange={setActiveTab}
        findingCount={report ? report.security_audit.findings.length : null}
        hasProductReport={hasProductReport}
        onOpenPalette={() => setPaletteOpen(true)}
      />

      <div className="relative z-10 mx-auto max-w-6xl px-4 pb-20 pt-10 sm:px-6">
        <CommandBar
          mode={scanMode}
          onModeChange={setScanMode}
          urlInput={urlInput}
          onUrlInputChange={setUrlInput}
          repoUrlInput={repoUrlInput}
          onRepoUrlInputChange={setRepoUrlInput}
          selectedArchive={selectedArchive}
          onSelectArchive={setSelectedArchive}
          onSubmit={handleStartScan}
          onRunSample={handleRunSample}
          isScanning={isScanning}
          showOnboarding={!report && !isScanning}
          inputRef={urlInputRef}
        />

        <AnimatePresence>
          {errorMessage ? (
            <motion.div
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.16 }}
              role="alert"
              className="mx-auto mt-6 flex max-w-3xl items-start gap-2.5 break-words rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/10 px-4 py-3 text-xs text-[#FCA5A5]"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EF4444]" />
              <div className="min-w-0">
                <span className="font-semibold text-[#F7F8F8]">
                  Scan Blocked or Failed:{" "}
                </span>
                {errorMessage}
              </div>
            </motion.div>
          ) : null}
        </AnimatePresence>

        <AnimatePresence>
          {isScanning || (events.length > 0 && !report) ? (
            <div className="mt-6">
              <LiveScanStepper
                events={events}
                isRunning={isScanning}
                startedAtMs={startedAtMs}
                mode={activeStreamMode}
              />
            </div>
          ) : null}
        </AnimatePresence>

        {report ? (
          <motion.div
            key={report.scan_id}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.22, ease: "easeOut" }}
            className="mt-8 space-y-5"
          >
            {activeTab === "security" ? (
              <div
                id="report-panel-security"
                role="tabpanel"
                aria-labelledby="report-tab-security"
                className="space-y-5"
              >
                <TelemetryStrip
                  report={report}
                  latencyMs={latencyMs}
                  isSample={isSampleReport}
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
              </div>
            ) : (
              <div
                id="report-panel-product"
                role="tabpanel"
                aria-labelledby="report-tab-product"
              >
                <ProductReportView
                  report={report.product_uniqueness_report}
                  target={report.target}
                  hasScan
                  onRunSample={handleRunSample}
                />
              </div>
            )}
          </motion.div>
        ) : activeTab === "product" && !isScanning ? (
          <div
            id="report-panel-product"
            role="tabpanel"
            aria-labelledby="report-tab-product"
            className="mt-8"
          >
            <ProductReportView
              report={null}
              target={null}
              hasScan={false}
              onRunSample={handleRunSample}
            />
          </div>
        ) : null}
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        actions={paletteActions}
      />
    </div>
  );
}
