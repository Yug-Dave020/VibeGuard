"use client";

import { AlertTriangle, RotateCcw } from "lucide-react";

interface ErrorBoundaryProps {
  error: Error & { digest?: string };
  reset: () => void;
}

export default function GlobalError({ error, reset }: ErrorBoundaryProps) {
  return (
    <main className="flex min-h-screen items-center justify-center bg-[#08090A] px-4 text-[#F7F8F8]">
      <div
        role="alert"
        className="w-full max-w-md rounded-xl border border-white/[0.08] bg-[#0F1012] p-6"
      >
        <div className="flex items-center gap-2.5 text-[#EF4444]">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <h1 className="text-sm font-semibold tracking-tight text-[#F7F8F8]">
            Something went wrong
          </h1>
        </div>
        <p className="mt-2.5 text-xs leading-relaxed text-[#8A8F98]">
          {error.message || "An unexpected error occurred while rendering the scanner workspace."}
        </p>
        <button
          type="button"
          onClick={reset}
          className="mt-5 inline-flex items-center gap-1.5 rounded-lg border border-white/[0.12] bg-[#15171A] px-3 py-1.5 text-xs font-medium text-[#F7F8F8] transition-colors duration-150 hover:border-white/[0.2] hover:bg-[#1C1F24] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#5E6AD2]"
        >
          <RotateCcw className="h-3.5 w-3.5" />
          <span>Try again</span>
        </button>
      </div>
    </main>
  );
}
