"use client";

import { useRef, type DragEvent, type FormEvent, type RefObject } from "react";
import { motion } from "framer-motion";
import {
  CornerDownLeft,
  FileArchive,
  FolderGit2,
  Globe,
  Play,
  Upload,
  X,
} from "lucide-react";
import { GitHubRepoPicker } from "@/components/GitHubRepoPicker";
import { OnboardingHero } from "@/components/OnboardingHero";
import { SpotlightSurface } from "@/components/SpotlightSurface";

export type ScanInputMode = "url" | "repo";

interface CommandBarProps {
  mode: ScanInputMode;
  onModeChange: (mode: ScanInputMode) => void;
  urlInput: string;
  onUrlInputChange: (value: string) => void;
  repoUrlInput: string;
  onRepoUrlInputChange: (value: string) => void;
  selectedArchive: File | null;
  onSelectArchive: (file: File | null) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
  onRunSample: () => void;
  isScanning: boolean;
  showOnboarding: boolean;
  inputRef: RefObject<HTMLInputElement>;
}

const MODES: ReadonlyArray<{ id: ScanInputMode; label: string }> = [
  { id: "url", label: "Live URL" },
  { id: "repo", label: "GitHub / ZIP" },
];

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function CommandBar({
  mode,
  onModeChange,
  urlInput,
  onUrlInputChange,
  repoUrlInput,
  onRepoUrlInputChange,
  selectedArchive,
  onSelectArchive,
  onSubmit,
  onRunSample,
  isScanning,
  showOnboarding,
  inputRef,
}: CommandBarProps) {
  const fileInputRef = useRef<HTMLInputElement>(null);

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    if (isScanning) return;
    const dropped = event.dataTransfer.files?.[0];
    if (dropped && dropped.name.toLowerCase().endsWith(".zip")) {
      onModeChange("repo");
      onRepoUrlInputChange("");
      onSelectArchive(dropped);
    }
  }

  return (
    <section className="mx-auto w-full max-w-3xl">
      {showOnboarding ? <OnboardingHero /> : null}

      <div onDragOver={(e) => e.preventDefault()} onDrop={handleDrop}>
        <SpotlightSurface
          spotlightSize={360}
          className="rounded-2xl border border-white/[0.08] border-t-white/15 bg-[#0F1012]/90 backdrop-blur-xl transition-colors duration-150 focus-within:border-[#5E6AD2]/70 focus-within:ring-2 focus-within:ring-[#5E6AD2]/25 hover:border-white/[0.16]"
        >
          <form onSubmit={onSubmit} className="p-2">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
              <div className="flex shrink-0 items-center rounded-xl border border-white/[0.08] bg-[#08090A] p-0.5">
                {MODES.map((item) => {
                  const isActive = mode === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => onModeChange(item.id)}
                      className={`relative flex items-center gap-1.5 rounded-[10px] px-2.5 py-1.5 text-xs font-medium transition-colors duration-150 ${
                        isActive
                          ? "text-[#F7F8F8]"
                          : "text-[#8A8F98] hover:text-[#F7F8F8]"
                      }`}
                    >
                      {isActive ? (
                        <motion.span
                          layoutId="scan-mode-pill"
                          transition={{
                            type: "spring",
                            stiffness: 440,
                            damping: 32,
                          }}
                          className="absolute inset-0 rounded-[10px] border border-white/[0.1] bg-[#15171A]"
                        />
                      ) : null}
                      <span className="relative z-10 flex items-center gap-1.5 whitespace-nowrap">
                        {item.id === "url" ? (
                          <Globe className="h-3.5 w-3.5" />
                        ) : (
                          <FolderGit2 className="h-3.5 w-3.5" />
                        )}
                        {item.label}
                      </span>
                    </button>
                  );
                })}
              </div>

              {mode === "url" ? (
                <div
                  key="url-input-group"
                  className="flex min-w-0 flex-1 items-center gap-2 pl-1"
                >
                  <input
                    key="url-text-input"
                    ref={inputRef}
                    type="text"
                    value={urlInput}
                    onChange={(e) => onUrlInputChange(e.target.value)}
                    placeholder="https://your-app.vercel.app"
                    aria-label="Target application URL"
                    disabled={isScanning}
                    className="min-w-0 flex-1 bg-transparent py-2 font-mono text-sm text-[#F7F8F8] placeholder-[#8A8F98]/60 outline-none disabled:opacity-50"
                  />

                  <button
                    type="submit"
                    disabled={isScanning}
                    className="inline-flex shrink-0 items-center gap-2 rounded-xl bg-[#5E6AD2] px-3.5 py-2 text-xs font-medium text-[#F7F8F8] transition-colors duration-150 hover:bg-[#6B77E0] focus:outline-none focus:ring-2 focus:ring-[#5E6AD2]/50 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <span>{isScanning ? "Scanning…" : "Scan"}</span>
                    <span className="hidden items-center gap-0.5 rounded border border-white/20 bg-black/20 px-1.5 py-0.5 font-mono text-[10px] text-white/90 sm:inline-flex">
                      Enter
                      <CornerDownLeft className="h-2.5 w-2.5" />
                    </span>
                  </button>
                </div>
              ) : (
                <div
                  key="repo-input-group"
                  className="flex min-w-0 flex-1 items-center gap-2 pl-1"
                >
                  <input
                    key="repo-zip-file-input"
                    ref={fileInputRef}
                    type="file"
                    accept=".zip,application/zip"
                    className="hidden"
                    onChange={(e) => {
                      const file = e.target.files?.[0] ?? null;
                      if (file) {
                        onRepoUrlInputChange("");
                        onSelectArchive(file);
                      }
                      e.target.value = "";
                    }}
                  />

                  {selectedArchive ? (
                    <div className="flex min-w-0 flex-1 items-center gap-2 rounded-lg border border-white/[0.1] bg-[#15171A] px-2.5 py-1.5">
                      <FileArchive className="h-3.5 w-3.5 shrink-0 text-[#5E6AD2]" />
                      <span className="truncate font-mono text-xs text-[#F7F8F8]">
                        {selectedArchive.name}
                      </span>
                      <span className="shrink-0 font-mono text-[10px] tabular-nums text-[#8A8F98]">
                        {formatBytes(selectedArchive.size)}
                      </span>
                      <button
                        type="button"
                        onClick={() => onSelectArchive(null)}
                        aria-label="Remove archive"
                        className="ml-auto rounded p-0.5 text-[#8A8F98] transition-colors hover:text-[#F7F8F8]"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ) : (
                    <input
                      key="repo-text-input"
                      ref={inputRef}
                      type="text"
                      value={repoUrlInput}
                      onChange={(e) => onRepoUrlInputChange(e.target.value)}
                      placeholder="https://github.com/owner/repo"
                      aria-label="Public GitHub repository URL"
                      disabled={isScanning}
                      className="min-w-0 flex-1 bg-transparent py-2 font-mono text-sm text-[#F7F8F8] placeholder-[#8A8F98]/60 outline-none disabled:opacity-50"
                    />
                  )}

                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => fileInputRef.current?.click()}
                    title="Upload .zip archive (max 25 MB)"
                    className="inline-flex shrink-0 items-center gap-1.5 rounded-xl border border-white/[0.1] bg-[#15171A] px-2.5 py-2 text-xs font-medium text-[#F7F8F8] transition-colors duration-150 hover:border-white/[0.2] disabled:opacity-50"
                  >
                    <Upload className="h-3.5 w-3.5 text-[#8A8F98]" />
                    <span className="hidden sm:inline">.ZIP</span>
                  </button>

                  <button
                    type="submit"
                    disabled={isScanning}
                    className="inline-flex shrink-0 items-center gap-2 rounded-xl bg-[#5E6AD2] px-3.5 py-2 text-xs font-medium text-[#F7F8F8] transition-colors duration-150 hover:bg-[#6B77E0] focus:outline-none focus:ring-2 focus:ring-[#5E6AD2]/50 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <span>{isScanning ? "Auditing…" : "Audit"}</span>
                    <span className="hidden items-center gap-0.5 rounded border border-white/20 bg-black/20 px-1.5 py-0.5 font-mono text-[10px] text-white/90 sm:inline-flex">
                      Enter
                      <CornerDownLeft className="h-2.5 w-2.5" />
                    </span>
                  </button>
                </div>
              )}
            </div>
          </form>
        </SpotlightSurface>
      </div>

      {mode === "repo" ? (
        <GitHubRepoPicker
          selectedUrl={repoUrlInput}
          disabled={isScanning}
          onSelectRepo={(htmlUrl) => {
            onSelectArchive(null);
            onRepoUrlInputChange(htmlUrl);
          }}
        />
      ) : null}

      <div className="mt-3 flex justify-center">
        <button
          type="button"
          onClick={onRunSample}
          disabled={isScanning}
          className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.08] bg-[#0F1012] px-2.5 py-1 text-xs font-medium text-[#F7F8F8] transition-colors duration-150 hover:border-white/[0.16] hover:bg-[#15171A] disabled:opacity-50"
        >
          <Play className="h-3 w-3 text-[#5E6AD2]" />
          Try Sample Scan
        </button>
      </div>
    </section>
  );
}
