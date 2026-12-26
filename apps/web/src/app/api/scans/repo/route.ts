import { NextResponse } from "next/server";
import { auth } from "@/auth";
import {
  buildInternalAuthHeaders,
  resolveBackendApiUrl,
} from "@/lib/backendApi";

export async function POST(request: Request) {
  const session = await auth();
  const username = session?.user?.username;

  let formData: FormData;
  try {
    formData = await request.formData();
  } catch {
    return NextResponse.json(
      { detail: "Invalid multipart form payload." },
      { status: 400 }
    );
  }

  try {
    const response = await fetch(`${resolveBackendApiUrl()}/api/scans/repo`, {
      method: "POST",
      headers: buildInternalAuthHeaders(username),
      body: formData,
      cache: "no-store",
    });

    const data: unknown = await response.json().catch(() => null);
    return NextResponse.json(
      data ?? { detail: `Scan request failed (HTTP ${response.status}).` },
      { status: response.status }
    );
  } catch {
    return NextResponse.json(
      { detail: "Unable to reach VibeGuard API." },
      { status: 502 }
    );
  }
}
