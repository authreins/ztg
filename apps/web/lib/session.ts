import { headers } from "next/headers";
import { controlURL } from "@/lib/control-url";

export type User = { id: string; email: string; role: "viewer" | "approver" | "admin" };

/** The signed-in user, or null. ztg-control decides this, for every request. */
export async function sessionUser(): Promise<User | null> {
  const response = await get("/api/v1/auth/session");
  if (response.status === 401) return null;
  return (await read<{ user: User }>(response)).user;
}

/** Whether the first admin is still missing. */
export async function needsSetup(): Promise<boolean> {
  return (await read<{ required: boolean }>(await get("/api/v1/auth/setup"))).required;
}

async function get(path: string) {
  const cookie = (await headers()).get("cookie") ?? "";
  return fetch(new URL(path, controlURL()), { headers: { cookie }, cache: "no-store", signal: AbortSignal.timeout(10_000) });
}

async function read<T>(response: Response): Promise<T> {
  if (!response.ok) throw new Error(`ztg-control answered ${response.status} to ${new URL(response.url).pathname}`);
  return response.json();
}
