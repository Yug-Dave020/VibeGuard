import Link from "next/link";
import { ArrowLeft, History, Shield } from "lucide-react";
import { auth, signIn } from "@/auth";

export default async function MyScansPage() {
  const session = await auth();
  const username = session?.user?.username ?? session?.user?.name;

  return (
    <main className="min-h-screen bg-[#08090A] text-[#F7F8F8]">
      <header className="h-12 w-full border-b border-white/[0.08] bg-[#08090A]">
        <div className="mx-auto flex h-full max-w-6xl items-center justify-between px-4 sm:px-6">
          <Link
            href="/"
            className="flex items-center gap-2 text-sm font-semibold tracking-tight text-[#F7F8F8]"
          >
            <span className="flex h-6 w-6 items-center justify-center rounded-md border border-white/[0.12] bg-[#15171A] text-[#F7F8F8]">
              <Shield className="h-3.5 w-3.5 stroke-[2]" />
            </span>
            <span>VibeGuard</span>
          </Link>

          <Link
            href="/"
            className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-transparent px-2.5 py-1 text-xs font-medium text-zinc-300 transition-colors hover:bg-zinc-900 hover:text-zinc-100"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>Back to Scanner</span>
          </Link>
        </div>
      </header>

      <section className="mx-auto max-w-3xl px-4 py-14 sm:px-6">
        <div className="rounded-xl border border-zinc-800 bg-[#0F1012] p-8 text-center">
          <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-md border border-zinc-800 bg-[#08090A] text-zinc-400">
            <History className="h-4 w-4" />
          </div>

          <h1 className="mt-4 text-base font-semibold tracking-tight text-[#F7F8F8]">
            My Scans
          </h1>

          {session?.user ? (
            <>
              <p className="mx-auto mt-2 max-w-md text-xs leading-relaxed text-zinc-400">
                Signed in as{" "}
                <span className="font-mono text-zinc-200">
                  @{username ?? "github-user"}
                </span>
                . Persistent per-user scan history backed by PostgreSQL will
                appear here once backend session sync is connected.
              </p>
              <div className="mt-5">
                <Link
                  href="/"
                  className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-transparent px-3.5 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:bg-zinc-900"
                >
                  Run a New Scan
                </Link>
              </div>
            </>
          ) : (
            <>
              <p className="mx-auto mt-2 max-w-md text-xs leading-relaxed text-zinc-400">
                Sign in with GitHub to view your saved security audits and
                product reports. Public URL and repository scans on the home
                page remain available without an account.
              </p>
              <form
                action={async () => {
                  "use server";
                  await signIn("github", { redirectTo: "/scans" });
                }}
                className="mt-5"
              >
                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-transparent px-3.5 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:bg-zinc-900"
                >
                  Sign in with GitHub
                </button>
              </form>
            </>
          )}
        </div>
      </section>
    </main>
  );
}
