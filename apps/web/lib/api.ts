export type ApiError = { code: string; message: string; retry_after_seconds?: number };

const unreachable: ApiError = { code: "UNREACHABLE", message: "The gateway did not answer. Check that ztg-control is running, then try again." };

/** Sends a change to ztg-control from the browser. Returns the error, or null if it worked. */
export async function post(path: string, body?: Record<string, string>): Promise<ApiError | null> {
  try {
    const response = await fetch(`/api/v1/${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body ?? {}),
    });
    if (response.ok) return null;
    const { error } = (await response.json()) as { error?: ApiError };
    return error?.message ? error : unreachable;
  } catch {
    return unreachable;
  }
}
