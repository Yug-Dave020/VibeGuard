import Link from "next/link";
import { AlertCircle, ArrowLeft, Clock, Shield } from "lucide-react";
import { auth, signIn } from "@/auth";
import { GitHubAuthControl } from "@/components/GitHubAuthControl";
import { SavedScanReportView } from "@/components/SavedScanReportView";
import {
  buildInternalAuthHeaders,
  resolveBackendApiUrl,
} from "@/lib/backendApi";
import type { ScanReport } from "@/types/scan";

interface ScanStateResponse {
  job_id: string;
  target?: string;
  status?: string;
  error?: string;
  report?: ScanReport;
}

interface ScanDetailPageProps {
  params: Promise<{ id: string }>;
}

export default async function SavedScanDetailPage({
  params,
}: ScanDetailPageProps) {
  const { id } = await params;
  const session = await auth();
  const username = session?.user?.username;

  if (!username) {
    return (
      <main className="min-h-screen bg-[#08090A] text-[#F7F8F8]">
        <header className="h-12 w-full border-b border-white/[0.08] bg-[#08090A]">
          <div className="mx-auto flex h-full max-w-6xl items-center justify-between px-4 sm:px-6">
            <Link
              href="/"
              className="flex items-center gap-2 text-sm font-semibold tracking-tight"
            >
              <span className="flex h-6 w-6 items-center justify-center rounded-md border border-white/[0.12] bg-[#15171A]">
                <Shield className="h-3.5 w-3.5 stroke-[2]" />
              </span>
              <span>VibeGuard</span>
            </Link>
            <GitHubAuthControl />
          </div>
        </header>
        <section className="mx-auto max-w-xl px-4 py-14 text-center">
          <div className="rounded-xl border border-zinc-800 bg-[#0F1012] p-8">
            <h1 className="text-base font-semibold">Sign in required</h1>
            <p className="mt-2 text-xs text-zinc-400">
              Sign in with GitHub to inspect your saved scan report.
            </p>
            <form
              action={async () => {
                "use server";
                await signIn("github", { redirectTo: `/scans/${id}` });
              }}
              className="mt-5"
            >
              <button
                type="submit"
                className="inline-flex items-center rounded-md border border-zinc-800 bg-transparent px-3.5 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:bg-zinc-900"
              >
                Sign in with GitHub
              </button>
            </form>
          </div>
        </section>
      </main>
    );
  }

  let state: ScanStateResponse | null = null;
  let fetchError: string | null = null;

  try {
    const response = await fetch(
      `${resolveBackendApiUrl()}/api/scans/${encodeURIComponent(id)}`,
      {
        headers: buildInternalAuthHeaders(username),
        cache: "no-store",
      }
    );
    if (response.ok) {
      state = (await response.json()) as ScanStateResponse;
    } else if (response.status === 404) {
      fetchError = "Scan not found or you do not have access to this report.";
    } else {
      fetchError = `Failed to load scan report (HTTP ${response.status}).`;
    }
  } catch {
    fetchError = "Unable to reach VibeGuard API.";
  }

  if (state?.report) {
    return <SavedScanReportView report={state.report} />;
  }

  const isFailed = state?.status === "FAILED";

  return (
    <main className="min-h-screen bg-[#08090A] text-[#F7F8F8]">
      <header className="h-12 w-full border-b border-white/[0.08] bg-[#08090A]">
        <div className="mx-auto flex h-full max-w-6xl items-center justify-between px-4 sm:px-6">
          <Link
            href="/scans"
            className="inline-flex items-center gap-1.5 text-xs font-medium text-zinc-300 hover:text-zinc-100"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>Back to My Scans</span>
          </Link>
          <GitHubAuthControl />
        </div>
      </header>

      <section className="mx-auto max-w-2xl px-4 py-14 sm:px-6">
        <div className="rounded-xl border border-zinc-800 bg-[#0F1012] p-8 text-center">
          <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-md border border-zinc-800 bg-[#08090A] text-zinc-400">
            {isFailed || fetchError ? (
              <AlertCircle className="h-4 w-4 text-red-400" />
            ) : (
              <Clock className="h-4 w-4 text-zinc-400" />
            )}
          </div>
          <h1 className="mt-4 text-sm font-semibold text-zinc-100">
            {fetchError
              ? "Report Unavailable"
              : isFailed
                ? "Scan Failed"
                : "Scan In Progress"}
          </h1>
          <p className="mx-auto mt-2 max-w-md text-xs leading-relaxed text-zinc-400">
            {fetchError ??
              state?.error ??
              "This scan has not finished yet. Refresh in a moment to view the completed report."}
          </p>
          {state?.target ? (
            <p className="mt-3 font-mono text-[11px] text-zinc-500">
              {state.target}
            </p>
          ) : null}
          <div className="mt-5 flex justify-center gap-2">
            <Link
              href="/scans"
              className="rounded-md border border-zinc-800 bg-transparent px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:bg-zinc-900"
            >
              Back to My Scans
            </Link>
            <Link
              href="/"
              className="rounded-md border border-zinc-800 bg-transparent px-3 py-1.5 text-xs font-medium text-zinc-400 transition-colors hover:bg-zinc-900 hover:text-zinc-200"
            >
              Run a New Scan
            </Link>
          </div>
        </div>
      </section>
    </main>
  );
}
