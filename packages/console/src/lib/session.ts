import { headers } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { cache } from "react";
import { forwardAuthHeaders, readSetupRequired } from "./api";
import { controlURL } from "./control-url";
import type { Role, User } from "./types";

/** The signed-in user, or null. ztg-control decides this, for every request. */
export const sessionUser = cache(async (): Promise<User | null> => {
  const response = await get("/api/v1/auth/session");
  if (response.status === 401) return null;
  return (await read<{ user: User }>(response)).user;
});

/** The signed-in user. Everybody else goes to the sign-in page. */
export async function requireUser(): Promise<User> {
  return (await sessionUser()) ?? redirect("/signin");
}

/** Whether the first admin is still missing. Returns false when local setup is not mounted (external AuthProvider). */
export async function needsSetup(): Promise<boolean> {
  return readSetupRequired(await get("/api/v1/auth/setup"));
}

/** Reads from the API as the signed-in user. One page asks for the same path only once. */
export const load = cache(async <T,>(path: string): Promise<T> => {
  const response = await get(`/api/v1/${path}`);
  if (response.status === 401) redirect("/signin");
  if (response.status === 404) notFound();
  return read<T>(response);
}) as <T>(path: string) => Promise<T>;

/** Checks a name from the address before it becomes part of a path. */
export function slug(name: string): string {
  return /^[a-z0-9-]{1,63}$/.test(name) ? name : notFound();
}

const ranks: Record<Role, number> = { viewer: 1, approver: 2, admin: 3 };

/** Whether to show a control. ztg-control checks the role again. */
export const can = (user: User, role: Role) => ranks[user.role] >= ranks[role];

async function get(path: string) {
  const incoming = await headers();
  return fetch(new URL(path, controlURL()), { headers: forwardAuthHeaders(incoming), cache: "no-store", signal: AbortSignal.timeout(10_000) });
}

async function read<T>(response: Response): Promise<T> {
  if (!response.ok) throw new Error(`ztg-control answered ${response.status} to ${new URL(response.url).pathname}`);
  return response.json();
}
