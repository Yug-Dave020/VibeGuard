import { NextResponse } from "next/server";
import { auth } from "@/auth";

export interface GitHubRepoSummary {
  id: number;
  full_name: string;
  html_url: string;
  private: boolean;
  default_branch: string;
  language: string | null;
  updated_at: string;
}

const GITHUB_REPOS_URL =
  "https://api.github.com/user/repos?sort=updated&per_page=50&affiliation=owner,collaborator,organization_member";

function parseGitHubRepo(raw: unknown): GitHubRepoSummary | null {
  if (!raw || typeof raw !== "object") return null;
  const item = raw as Record<string, unknown>;
  if (
    typeof item.id !== "number" ||
    typeof item.full_name !== "string" ||
    typeof item.html_url !== "string"
  ) {
    return null;
  }
  return {
    id: item.id,
    full_name: item.full_name,
    html_url: item.html_url,
    private: Boolean(item.private),
    default_branch:
      typeof item.default_branch === "string" ? item.default_branch : "main",
    language: typeof item.language === "string" ? item.language : null,
    updated_at: typeof item.updated_at === "string" ? item.updated_at : "",
  };
}

export async function GET() {
  const session = await auth();
  if (!session?.accessToken) {
    return NextResponse.json(
      { error: "Authentication required" },
      { status: 401 }
    );
  }

  let response: Response;
  try {
    response = await fetch(GITHUB_REPOS_URL, {
      headers: {
        Authorization: `Bearer ${session.accessToken}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
      },
      cache: "no-store",
    });
  } catch {
    return NextResponse.json(
      { error: "Unable to reach GitHub API. Please try again." },
      { status: 502 }
    );
  }

  if (response.status === 401) {
    return NextResponse.json(
      { error: "GitHub session expired. Please sign in again." },
      { status: 401 }
    );
  }

  if (response.status === 403 || response.status === 429) {
    const remaining = response.headers.get("x-ratelimit-remaining");
    const message =
      remaining === "0" || response.status === 429
        ? "GitHub API rate limit reached. Try again shortly."
        : "GitHub denied access to repository list.";
    return NextResponse.json(
      { error: message },
      { status: response.status === 429 ? 429 : 403 }
    );
  }

  if (!response.ok) {
    return NextResponse.json(
      { error: `GitHub API returned status ${response.status}.` },
      { status: 502 }
    );
  }

  try {
    const payload: unknown = await response.json();
    if (!Array.isArray(payload)) {
      return NextResponse.json([], { status: 200 });
    }
    const repos: GitHubRepoSummary[] = [];
    for (const item of payload) {
      const parsed = parseGitHubRepo(item);
      if (parsed) repos.push(parsed);
    }
    return NextResponse.json(repos, { status: 200 });
  } catch {
    return NextResponse.json(
      { error: "Received invalid JSON from GitHub API." },
      { status: 502 }
    );
  }
}
