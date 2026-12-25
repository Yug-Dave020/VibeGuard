export default function Loading() {
  return (
    <main
      role="status"
      aria-label="Loading VibeGuard"
      className="min-h-screen bg-[#08090A] text-[#F7F8F8]"
    >
      <div className="h-12 w-full border-b border-white/[0.08] bg-[#08090A]/80" />
      <div className="mx-auto max-w-6xl px-4 pb-20 pt-10 sm:px-6">
        <div className="mx-auto max-w-3xl space-y-4">
          <div className="h-7 w-56 animate-pulse rounded-md bg-white/[0.06]" />
          <div className="h-14 w-full animate-pulse rounded-xl border border-white/[0.08] bg-[#0F1012]" />
          <div className="flex items-center gap-3">
            <div className="h-7 w-28 animate-pulse rounded-md bg-white/[0.05]" />
            <div className="h-7 w-36 animate-pulse rounded-md bg-white/[0.04]" />
          </div>
        </div>
      </div>
    </main>
  );
}
