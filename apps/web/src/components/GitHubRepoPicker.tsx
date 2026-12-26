"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Check,
  ChevronDown,
  FolderGit2,
  Loader2,
  Lock,
  RefreshCw,
  Search,
} from "lucide-react";
import { signIn, useSession } from "next-auth/react";
import type { GitHubRepoSummary } from "@/app/api/github/repos/route";

interface GitHubRepoPickerProps {
  selectedUrl: string;
  disabled: boolean;
  onSelectRepo: (htmlUrl: string) => void;
}

export function GitHubRepoPicker({
  selectedUrl,
  disabled,
  onSelectRepo,
}: GitHubRepoPickerProps) {
  const { data: session, status } = useSession();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [repos, setRepos] = useState<GitHubRepoSummary[]>([]);
  const [hasLoaded, setHasLoaded] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const containerRef = useRef<HTMLDivElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);

  const fetchRepos = useCallback(async () => {
    setIsLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/github/repos", { cache: "no-store" });
      const data: unknown = await res.json();
      if (!res.ok) {
        const msg =
          data &&
          typeof data === "object" &&
          "error" in data &&
          typeof (data as { error: unknown }).error === "string"
            ? (data as { error: string }).error
            : "Could not load GitHub repositories.";
        setError(msg);
        return;
      }
      if (Array.isArray(data)) {
        setRepos(data as GitHubRepoSummary[]);
        setHasLoaded(true);
      }
    } catch {
      setError("Network error while loading GitHub repositories.");
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!open) return;

    if (!hasLoaded && !isLoading) {
      void fetchRepos();
    }
    searchInputRef.current?.focus();

    function handleOutsideClick(event: MouseEvent) {
      if (
        containerRef.current &&
        !containerRef.current.contains(event.target as Node)
      ) {
        setOpen(false);
      }
    }

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setOpen(false);
      }
    }

    document.addEventListener("mousedown", handleOutsideClick);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handleOutsideClick);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [open, hasLoaded, isLoading, fetchRepos]);

  const filteredRepos = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return repos;
    return repos.filter(
      (repo) =>
        repo.full_name.toLowerCase().includes(q) ||
        (repo.language && repo.language.toLowerCase().includes(q))
    );
  }, [repos, query]);

  const selectedRepo = useMemo(() => {
    const normalized = selectedUrl.trim().replace(/\/+$/, "").toLowerCase();
    if (!normalized) return null;
    return (
      repos.find(
        (repo) => repo.html_url.replace(/\/+$/, "").toLowerCase() === normalized
      ) ?? null
    );
  }, [repos, selectedUrl]);

  if (status === "loading") {
    return null;
  }

  if (!session?.user) {
    return (
      <div className="mt-2.5 flex items-center justify-center gap-1.5 text-[11px] text-zinc-500">
        <span>Want to pick from your repositories?</span>
        <button
          type="button"
          onClick={() => void signIn("github")}
          className="font-medium text-zinc-300 underline decoration-zinc-700 underline-offset-2 transition-colors hover:text-zinc-100 hover:decoration-zinc-500"
        >
          Sign in with GitHub
        </button>
      </div>
    );
  }

  return (
    <div ref={containerRef} className="relative mt-2.5">
      <button
        type="button"
        disabled={disabled}
        onClick={() => setOpen((prev) => !prev)}
        aria-haspopup="listbox"
        aria-expanded={open}
        className="flex w-full items-center justify-between gap-2 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-200 transition-colors duration-150 hover:border-zinc-700 hover:bg-zinc-900 focus-visible:border-zinc-500 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-50"
      >
        <span className="flex min-w-0 items-center gap-2">
          <FolderGit2 className="h-3.5 w-3.5 shrink-0 text-zinc-400" />
          <span className="truncate font-mono text-[11px] text-zinc-300">
            {selectedRepo
              ? selectedRepo.full_name
              : "Pick from your GitHub repositories"}
          </span>
        </span>
        <ChevronDown
          className={`h-3.5 w-3.5 shrink-0 text-zinc-500 transition-transform duration-150 ${
            open ? "rotate-180" : ""
          }`}
        />
      </button>

      {open ? (
        <div
          role="listbox"
          aria-label="Your GitHub repositories"
          className="absolute left-0 right-0 z-30 mt-1.5 overflow-hidden rounded-lg border border-zinc-800 bg-zinc-950"
        >
          <div className="flex items-center gap-2 border-b border-zinc-800 px-3 py-2">
            <Search className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
            <input
              ref={searchInputRef}
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter repositories by name or language..."
              aria-label="Filter GitHub repositories"
              className="min-w-0 flex-1 bg-transparent font-mono text-xs text-zinc-200 placeholder-zinc-500 outline-none"
            />
            <button
              type="button"
              onClick={() => void fetchRepos()}
              disabled={isLoading}
              title="Refresh repositories"
              aria-label="Refresh repositories"
              className="rounded p-1 text-zinc-500 transition-colors hover:bg-zinc-900 hover:text-zinc-200 disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3 w-3 ${isLoading ? "animate-spin" : ""}`}
              />
            </button>
          </div>

          <div className="vg-scroll max-h-60 overflow-y-auto p-1">
            {isLoading && !hasLoaded ? (
              <div className="flex items-center justify-center gap-2 py-6 text-xs text-zinc-400">
                <Loader2 className="h-3.5 w-3.5 animate-spin text-zinc-400" />
                <span>Loading repositories...</span>
              </div>
            ) : error ? (
              <div className="flex flex-col items-center gap-2 px-3 py-5 text-center text-xs text-zinc-400">
                <p className="text-red-300">{error}</p>
                <button
                  type="button"
                  onClick={() => void fetchRepos()}
                  className="rounded border border-zinc-800 bg-transparent px-2.5 py-1 text-[11px] text-zinc-300 transition-colors hover:bg-zinc-900 hover:text-zinc-100"
                >
                  Retry
                </button>
              </div>
            ) : filteredRepos.length === 0 ? (
              <div className="px-3 py-6 text-center text-xs text-zinc-500">
                {repos.length === 0
                  ? "No repositories found on your GitHub account."
                  : "No repositories match your filter."}
              </div>
            ) : (
              filteredRepos.map((repo) => {
                const isSelected = selectedRepo?.id === repo.id;
                return (
                  <button
                    key={repo.id}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    onClick={() => {
                      onSelectRepo(repo.html_url);
                      setOpen(false);
                      setQuery("");
                    }}
                    className={`flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left transition-colors ${
                      isSelected
                        ? "bg-zinc-900 text-zinc-100"
                        : "text-zinc-300 hover:bg-zinc-900/70 hover:text-zinc-100"
                    }`}
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      {isSelected ? (
                        <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                      ) : (
                        <span className="h-3.5 w-3.5 shrink-0" />
                      )}
                      <span className="truncate font-mono text-xs">
                        {repo.full_name}
                      </span>
                    </div>

                    <div className="flex shrink-0 items-center gap-2">
                      {repo.language ? (
                        <span className="hidden font-mono text-[10px] text-zinc-500 sm:inline">
                          {repo.language}
                        </span>
                      ) : null}
                      <span className="inline-flex items-center gap-1 rounded border border-zinc-800 bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400">
                        {repo.private ? (
                          <Lock className="h-2.5 w-2.5 text-zinc-500" />
                        ) : null}
                        {repo.private ? "Private" : "Public"}
                      </span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
