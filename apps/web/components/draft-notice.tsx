import { LinkButton } from "@/components/button";
import { Icon } from "@/components/icon";
import { load } from "@/lib/session";
import type { Policy } from "@/lib/types";

/** Says that something is not in effect yet, wherever people change what the policy is made of. */
export async function DraftNotice() {
  const policy = await load<Policy>("policy");
  if (!policy.changed || (policy.agents.length === 0 && policy.connectors.length === 0)) return null;
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2.5 rounded-2xl bg-ring-soft py-2.5 pr-2.5 pl-4.5">
      <Icon name="policies" className="size-5 text-primary" />
      <p className="min-w-0 flex-1 basis-60 font-medium">
        You have changes that are not published. <span className="font-normal text-muted-foreground">Agents don’t see them yet.</span>
      </p>
      <LinkButton href="/policies" look="primary">
        Review and publish
      </LinkButton>
    </div>
  );
}
