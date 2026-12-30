export type ApiError = { code: string; message: string; retry_after_seconds?: number };
export type Result<T> = { ok: true; data: T } | { ok: false; error: ApiError };

const unreachable: ApiError = { code: "UNREACHABLE", message: "The gateway did not answer. Check that ztg-control is running, then try again." };

function parseJSON(text: string): unknown {
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/** Asks ztg-control from the browser. It never throws, so that no failure can look like a success. */
export async function send<T = null>(method: "GET" | "POST" | "PUT" | "DELETE", path: string, body?: unknown): Promise<Result<T>> {
  let response: Response;
  try {
    response = await fetch(`/api/v1/${path}`, {
      method,
      headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    return { ok: false, error: unreachable };
  }

  const text = response.status === 204 ? "" : await response.text();
  const answer = parseJSON(text);
  if (response.ok) {
    if (response.status !== 204 && text && answer === null) {
      return { ok: false, error: { code: "INVALID_RESPONSE", message: "The gateway returned an unreadable response." } };
    }
    return { ok: true, data: answer as T };
  }

  const error = (answer as { error?: ApiError } | null)?.error;
  if (error?.message) return { ok: false, error };
  return { ok: false, error: { code: `HTTP_${response.status}`, message: `The gateway returned HTTP ${response.status}.` } };
}

/** Reads /api/v1/auth/setup, treating 404 as "local setup not mounted" (external AuthProvider). */
export async function readSetupRequired(response: Pick<Response, "status" | "ok" | "url" | "json">): Promise<boolean> {
  if (response.status === 404) return false;
  if (!response.ok) throw new Error(`ztg-control answered ${response.status} to ${new URL(response.url).pathname}`);
  const data = (await response.json()) as { required: boolean };
  return data.required;
}

/** Extracts authentication headers safe to forward from the console server to ztg-control. */
export function forwardAuthHeaders(incoming: Pick<Headers, "get">): Record<string, string> {
  const out: Record<string, string> = {};
  const cookie = incoming.get("cookie");
  if (cookie) out.cookie = cookie;
  const authorization = incoming.get("authorization");
  if (authorization) out.authorization = authorization;
  return out;
}
