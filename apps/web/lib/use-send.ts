"use client";

import { useRouter } from "next/navigation";
import { useState, useTransition } from "react";
import { send, type ApiError, type Result } from "@/lib/api";

/**
 * Sends a change, then loads the page's data again. busy stays true until the page shows what
 * ztg-control says, so nothing looks done before it is.
 */
export function useSend() {
  const router = useRouter();
  const [sending, setSending] = useState(false);
  const [refreshing, startTransition] = useTransition();
  const [error, setError] = useState<ApiError | null>(null);

  async function run<T = null>(method: "POST" | "PUT" | "DELETE", path: string, body?: unknown): Promise<Result<T>> {
    setSending(true);
    setError(null);
    const result = await send<T>(method, path, body);
    setSending(false);
    if (!result.ok) setError(result.error);
    startTransition(() => router.refresh());
    return result;
  }
  return { run, busy: sending || refreshing, error, setError };
}
