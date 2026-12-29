export type ApiError = { code: string; message: string; retry_after_seconds?: number };
export type Result<T> = { ok: true; data: T } | { ok: false; error: ApiError };

const unreachable: ApiError = { code: "UNREACHABLE", message: "The gateway did not answer. Check that ztg-control is running, then try again." };

/** Asks ztg-control from the browser. It never throws, so that no failure can look like a success. */
export async function send<T = null>(method: "GET" | "POST" | "PUT" | "DELETE", path: string, body?: unknown): Promise<Result<T>> {
  try {
    const response = await fetch(`/api/v1/${path}`, {
      method,
      headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const answer = response.status === 204 ? null : await response.json();
    if (response.ok) return { ok: true, data: answer };
    const error = (answer as { error?: ApiError } | null)?.error;
    return { ok: false, error: error?.message ? error : unreachable };
  } catch {
    return { ok: false, error: unreachable };
  }
}
