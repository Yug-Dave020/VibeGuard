"use client";

import { useEffect, useRef, useState } from "react";
import Image from "next/image";
import Link from "next/link";
import { ChevronDown, History, LogOut } from "lucide-react";
import { signIn, signOut, useSession } from "next-auth/react";

function GitHubIcon({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden="true"
      className={className}
    >
      <path d="M12 .5C5.65.5.5 5.65.5 12a11.5 11.5 0 0 0 7.86 10.92c.58.1.79-.25.79-.56v-2.16c-3.2.7-3.87-1.36-3.87-1.36-.52-1.33-1.28-1.69-1.28-1.69-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.55-.29-5.24-1.28-5.24-5.68 0-1.26.45-2.28 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.18 1.18a11.03 11.03 0 0 1 5.79 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.83 1.19 3.09 0 4.41-2.69 5.39-5.25 5.67.41.36.78 1.06.78 2.13v3.16c0 .31.21.67.8.56A11.5 11.5 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5Z" />
    </svg>
  );
}

export function GitHubAuthControl() {
  const { data: session, status } = useSession();
  const [menuOpen, setMenuOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!menuOpen) return;

    function handleClickOutside(event: MouseEvent) {
      if (
        containerRef.current &&
        !containerRef.current.contains(event.target as Node)
      ) {
        setMenuOpen(false);
      }
    }

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setMenuOpen(false);
      }
    }

    document.addEventListener("mousedown", handleClickOutside);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handleClickOutside);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [menuOpen]);

  if (status === "loading") {
    return (
      <div
        aria-hidden="true"
        className="h-7 w-24 shrink-0 rounded-md border border-zinc-800 bg-zinc-900/50"
      />
    );
  }

  if (!session?.user) {
    return (
      <button
        type="button"
        onClick={() => void signIn("github")}
        className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-zinc-800 bg-transparent px-2.5 py-1 text-xs font-medium text-zinc-200 transition-colors duration-150 hover:bg-zinc-900 hover:text-zinc-100 focus-visible:border-zinc-500 focus-visible:outline-none"
      >
        <GitHubIcon className="h-3.5 w-3.5 shrink-0" />
        <span className="hidden sm:inline">Sign in with GitHub</span>
        <span className="sm:hidden">Sign in</span>
      </button>
    );
  }

  const username =
    session.user.username ??
    session.user.name?.replace(/\s+/g, "").toLowerCase() ??
    "account";
  const avatarUrl = session.user.avatarUrl ?? session.user.image ?? null;

  return (
    <div ref={containerRef} className="relative shrink-0">
      <button
        type="button"
        onClick={() => setMenuOpen((prev) => !prev)}
        aria-haspopup="menu"
        aria-expanded={menuOpen}
        className="inline-flex items-center gap-2 rounded-md border border-zinc-800 bg-transparent px-2 py-1 text-xs text-zinc-200 transition-colors duration-150 hover:bg-zinc-900 focus-visible:border-zinc-500 focus-visible:outline-none"
      >
        {avatarUrl ? (
          <Image
            src={avatarUrl}
            alt={`@${username}`}
            width={18}
            height={18}
            className="h-[18px] w-[18px] rounded-full border border-zinc-700 object-cover"
          />
        ) : (
          <span className="flex h-[18px] w-[18px] items-center justify-center rounded-full border border-zinc-700 bg-zinc-900 font-mono text-[10px] uppercase text-zinc-300">
            {username.charAt(0)}
          </span>
        )}
        <span className="hidden max-w-[110px] truncate font-mono text-[11px] text-zinc-200 sm:inline">
          @{username}
        </span>
        <ChevronDown className="h-3 w-3 text-zinc-400" />
      </button>

      {menuOpen ? (
        <div
          role="menu"
          className="absolute right-0 mt-1.5 w-44 rounded-md border border-zinc-800 bg-[#0F1012] py-1"
        >
          <div className="border-b border-zinc-800 px-3 py-1.5">
            <p className="truncate font-mono text-[11px] text-zinc-300">
              @{username}
            </p>
            {session.user.email ? (
              <p className="truncate text-[10px] text-zinc-500">
                {session.user.email}
              </p>
            ) : null}
          </div>

          <Link
            href="/scans"
            role="menuitem"
            onClick={() => setMenuOpen(false)}
            className="flex w-full items-center gap-2 px-3 py-1.5 text-xs text-zinc-300 transition-colors hover:bg-zinc-900 hover:text-zinc-100"
          >
            <History className="h-3.5 w-3.5 text-zinc-400" />
            <span>My Scans</span>
          </Link>

          <button
            type="button"
            role="menuitem"
            onClick={() => {
              setMenuOpen(false);
              void signOut({ callbackUrl: "/" });
            }}
            className="flex w-full items-center gap-2 border-t border-zinc-800 px-3 py-1.5 text-left text-xs text-zinc-400 transition-colors hover:bg-zinc-900 hover:text-zinc-100"
          >
            <LogOut className="h-3.5 w-3.5 text-zinc-500" />
            <span>Sign out</span>
          </button>
        </div>
      ) : null}
    </div>
  );
}
