"use client";

import { useEffect, useState } from "react";
import { motion } from "framer-motion";
import { Check } from "lucide-react";
import type { ScanInputMode } from "@/components/CommandBar";
import type { ScanProgressEvent } from "@/types/scan";

const URL_STEP_NODES = [
  { id: "dns", label: "DNS" },
  { id: "tls", label: "TLS" },
  { id: "headers", label: "HEADERS" },
  { id: "js", label: "JS BUNDLES" },
  { id: "endpoints", label: "ENDPOINTS" },
  { id: "done", label: "DONE" },
] as const;

const REPO_STEP_NODES = [
  { id: "ingest", label: "SANDBOX" },
  { id: "semgrep", label: "SEMGREP" },
  { id: "registry", label: "REGISTRY" },
  { id: "trivy", label: "TRIVY" },
  { id: "semantic", label: "SEMANTIC" },
  { id: "done", label: "DONE" },
] as const;

function resolveNodeIndex(
  latest: ScanProgressEvent | undefined,
  isRunning: boolean,
  mode: ScanInputMode
): number {
  if (!isRunning) return 5;
  if (!latest) return 0;

  if (mode === "repo") {
    switch (latest.step) {
      case "queued":
      case "ingest":
        return 0;
      case "semgrep":
      case "secrets":
        return 1;
      case "registry":
        return 2;
      case "trivy":
        return 3;
      case "semantic":
      case "scoring":
      case "product":
        return 4;
      default:
        return 0;
    }
  }

  switch (latest.step) {
    case "queued":
    case "ssrf_check":
      return 0;
    case "http_posture":
      return 2;
    case "js_bundles":
      return 3;
    case "passive_probes":
      return 4;
    case "scoring":
      return 5;
    default:
      return 1;
  }
}

interface LiveScanStepperProps {
  events: ScanProgressEvent[];
  isRunning: boolean;
  startedAtMs: number | null;
  mode: ScanInputMode;
}

export function LiveScanStepper({
  events,
  isRunning,
  startedAtMs,
  mode,
}: LiveScanStepperProps) {
  const [elapsedMs, setElapsedMs] = useState(0);

  useEffect(() => {
    if (!isRunning || startedAtMs === null) return;
    const timer = window.setInterval(() => {
      setElapsedMs(Date.now() - startedAtMs);
    }, 100);
    return () => window.clearInterval(timer);
  }, [isRunning, startedAtMs]);

  const nodes = mode === "repo" ? REPO_STEP_NODES : URL_STEP_NODES;
  const latest = events[events.length - 1];
  const activeIdx = resolveNodeIndex(latest, isRunning, mode);
  const progressPct = Math.round((activeIdx / (nodes.length - 1)) * 100);

  return (
    <motion.section
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -4 }}
      transition={{ duration: 0.2 }}
      className="mx-auto w-full max-w-4xl overflow-hidden rounded-xl border border-white/[0.08] bg-[#0F1012] p-5"
    >
      <div className="flex items-center justify-between gap-4">
        <div className="flex items-center gap-2">
          <span className="relative flex h-2 w-2">
            {isRunning ? (
              <motion.span
                animate={{ scale: [1, 2.1, 1], opacity: [0.7, 0, 0.7] }}
                transition={{ duration: 1.4, repeat: Infinity }}
                className="absolute inline-flex h-full w-full rounded-full bg-[#5E6AD2]"
              />
            ) : null}
            <span
              className={`relative inline-flex h-2 w-2 rounded-full ${
                isRunning ? "bg-[#5E6AD2]" : "bg-[#10B981]"
              }`}
            />
          </span>
          <span className="text-xs font-medium text-[#F7F8F8]">
            {isRunning
              ? mode === "repo"
                ? "Isolated Static Audit (SSE)"
                : "Live SSE Telemetry"
              : "Scan Complete"}
          </span>
        </div>

        <span className="font-mono text-xs tabular-nums text-[#8A8F98]">
          {(elapsedMs / 1000).toFixed(1)}s
        </span>
      </div>

      <div className="relative mt-5">
        <div className="absolute left-3 right-3 top-2.5 h-px bg-white/[0.08]" />
        <motion.div
          className="absolute left-3 top-2.5 h-px bg-[#5E6AD2]"
          initial={{ width: "0%" }}
          animate={{ width: `calc(${progressPct}% - 12px)` }}
          transition={{ duration: 0.28, ease: "easeOut" }}
        />

        <div className="relative grid grid-cols-3 gap-y-4 sm:grid-cols-6">
          {nodes.map((node, index) => {
            const isCompleted = !isRunning || index < activeIdx;
            const isActive = isRunning && index === activeIdx;

            return (
              <div
                key={node.id}
                className="flex flex-col items-center gap-2 text-center"
              >
                <div className="relative flex h-5 w-5 items-center justify-center">
                  {isActive ? (
                    <motion.span
                      animate={{ scale: [1, 1.75, 1], opacity: [0.5, 0, 0.5] }}
                      transition={{ duration: 1.3, repeat: Infinity }}
                      className="absolute inset-0 rounded-full bg-[#5E6AD2]/40"
                    />
                  ) : null}
                  <span
                    className={`relative flex h-5 w-5 items-center justify-center rounded-full border text-[10px] transition-colors duration-200 ${
                      isCompleted
                        ? "border-[#10B981]/50 bg-[#10B981]/15 text-[#10B981]"
                        : isActive
                          ? "border-[#5E6AD2] bg-[#15171A] text-[#F7F8F8]"
                          : "border-white/[0.1] bg-[#08090A] text-[#8A8F98]"
                    }`}
                  >
                    {isCompleted ? (
                      <Check className="h-3 w-3 stroke-[2.5]" />
                    ) : (
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${
                          isActive ? "bg-[#5E6AD2]" : "bg-white/20"
                        }`}
                      />
                    )}
                  </span>
                </div>

                <span
                  className={`font-mono text-[10px] tracking-wider ${
                    isActive
                      ? "text-[#F7F8F8]"
                      : isCompleted
                        ? "text-[#8A8F98]"
                        : "text-[#8A8F98]/50"
                  }`}
                >
                  {node.label}
                </span>
              </div>
            );
          })}
        </div>
      </div>

      {latest ? (
        <div className="vg-scroll mt-4 overflow-x-auto whitespace-nowrap rounded-lg border border-white/[0.06] bg-[#08090A] px-3 py-2 font-mono text-[11px] text-[#8A8F98]">
          <span className="mr-2 text-[#5E6AD2]">[{latest.step}]</span>
          <span className="text-[#F7F8F8]/90">{latest.message}</span>
        </div>
      ) : null}
    </motion.section>
  );
}
