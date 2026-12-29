import { LinkButton } from "@/components/button";
import { Note } from "@/components/ui";
import { load } from "@/lib/session";
import type { Policy } from "@/lib/types";

/** Says that something is not in effect yet, wherever people change what the policy is made of. */
export async function DraftNotice() {
  const policy = await load<Policy>("policy");
  if (!policy.changed || (policy.agents.length === 0 && policy.connectors.length === 0)) return null;
  return (
    <Note tone="wait" className="flex flex-wrap items-center justify-between gap-3">
      <span>You have changes that are not published. Agents don’t see them yet.</span>
      <LinkButton href="/policies">Review and publish</LinkButton>
    </Note>
  );
}
