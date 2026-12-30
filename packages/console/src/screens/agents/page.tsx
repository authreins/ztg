import type { Metadata } from "next";
import Link from "next/link";
import { LinkButton } from "../../components/button";
import { DraftNotice } from "../../components/draft-notice";
import { Icon } from "../../components/icon";
import { Badge, Empty, PageHead } from "../../components/ui";
import { can, load, requireUser } from "../../lib/session";
import type { Agent, Policy } from "../../lib/types";
import { callers } from "./callers";
import { Status } from "./status";

export const metadata: Metadata = { title: "Agents" };

export default async function AgentsPage() {
  const user = await requireUser();
  const [{ agents }, policy] = await Promise.all([load<{ agents: Agent[] }>("agents"), load<Policy>("policy")]);
  const add = can(user, "admin") && (
    <LinkButton href="/agents/new" look="primary">
      <Icon name="plus" className="size-4.5" />
      New agent
    </LinkButton>
  );
  return (
    <>
      <PageHead title="Agents" action={agents.length > 0 && add}>
        Who can call your tools, and what each one may do.
      </PageHead>
      <DraftNotice />
      {agents.length === 0 ? (
        <Empty icon="agents" title="No agents yet" action={add}>
          Make one for each program that calls tools, for example Claude Code on your computer.
        </Empty>
      ) : (
        <div className="grid grid-cols-[minmax(0,1fr)] gap-4 md:grid-cols-2">
          {agents.map((a) => {
            const live = policy.agents.find((p) => p.id === a.id)?.published;
            return (
              <article key={a.id} className="group relative flex flex-col gap-5 rounded-[22px] border border-border bg-card p-5 shadow-xs transition-shadow hover:shadow-card sm:p-6">
                <div className="flex items-start gap-4">
                  <Badge icon="agents" className="size-12 rounded-2xl" />
                  <div className="min-w-0 flex-1">
                    <h2 className="text-xl leading-snug font-semibold tracking-[-0.02em] break-words">
                      <Link href={`/agents/${a.slug}`} className="after:absolute after:inset-0 after:rounded-[22px]">
                        {a.name}
                      </Link>
                    </h2>
                    <p className="text-[14.5px] text-muted-foreground">{callers[a.caller_mode].label}</p>
                  </div>
                  <Status agent={a} published={live} />
                </div>
                <ul className="mt-auto flex flex-col gap-2 border-t border-border pt-4 text-[14.5px]">
                  <li className="flex gap-2.5">
                    <Icon name="policies" className="mt-0.5 size-4.5 text-faint" />
                    <span className="min-w-0 break-words">{a.packs.join(", ") || "No pack, so it may do nothing"}</span>
                  </li>
                  {live?.limits?.map((limit) => (
                    <li key={limit} className="flex gap-2.5">
                      <Icon name="limit" className="mt-0.5 size-4.5 text-faint" />
                      <span className="min-w-0 break-words">{capital(limit.split(": ").at(-1) ?? limit)}</span>
                    </li>
                  ))}
                </ul>
              </article>
            );
          })}
        </div>
      )}
    </>
  );
}

const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);
