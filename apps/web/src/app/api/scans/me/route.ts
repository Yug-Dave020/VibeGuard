import { NextResponse } from "next/server";
import { auth } from "@/auth";
import {
  buildInternalAuthHeaders,
  resolveBackendApiUrl,
} from "@/lib/backendApi";

export interface ScanHistoryItem {
  id: string;
  target: string;
  mode: string;
  status: string;
  score: number | null;
  grade: string | null;
  created_at: string;
  completed_at: string | null;
}

export async function GET() {
  const session = await auth();
  const username = session?.user?.username;
  if (!username) {
    return NextResponse.json(
      { error: "Authentication required" },
      { status: 401 }
    );
  }

  try {
    const response = await fetch(`${resolveBackendApiUrl()}/api/scans/me`, {
      method: "GET",
      headers: buildInternalAuthHeaders(username),
      cache: "no-store",
    });

    const data: unknown = await response.json().catch(() => null);
    if (!response.ok) {
      const detail =
        data &&
        typeof data === "object" &&
        "detail" in data &&
        typeof (data as { detail: unknown }).detail === "string"
          ? (data as { detail: string }).detail
          : `Failed to fetch scans (HTTP ${response.status}).`;
      return NextResponse.json({ error: detail }, { status: response.status });
    }

    return NextResponse.json(Array.isArray(data) ? data : [], { status: 200 });
  } catch {
    return NextResponse.json(
      { error: "Unable to reach VibeGuard API." },
      { status: 502 }
    );
  }
}
