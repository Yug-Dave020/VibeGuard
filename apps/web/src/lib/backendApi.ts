/** Server-side helpers for forwarding authenticated requests to FastAPI. */

export function resolveBackendApiUrl(): string {
  const raw =
    process.env.INTERNAL_API_URL ||
    process.env.NEXT_PUBLIC_API_URL ||
    "http://localhost:8000";
  return raw.replace(/\/+$/, "");
}

export function buildInternalAuthHeaders(
  username?: string | null
): Record<string, string> {
  const headers: Record<string, string> = {};
  if (username && username.trim().length > 0) {
    headers["X-User-Id"] = username.trim();
  }
  const secret = process.env.INTERNAL_API_SECRET?.trim();
  if (secret) {
    headers["X-Internal-Secret"] = secret;
  }
  return headers;
}
