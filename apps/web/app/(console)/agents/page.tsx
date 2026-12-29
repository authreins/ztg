import type { Metadata } from "next";
import Link from "next/link";
import { LinkButton } from "@/components/button";
import { DraftNotice } from "@/components/draft-notice";
import { Card, Cell, Facts, Grid, PageHead, Pill } from "@/components/ui";
import { can, load, requireUser } from "@/lib/session";
import type { Agent, Policy } from "@/lib/types";
import { callers } from "./callers";

export const metadata: Metadata = { title: "Agents" };

export default async function AgentsPage() {
  const user = await requireUser();
  const [{ agents }, policy] = await Promise.all([load<{ agents: Agent[] }>("agents"), load<Policy>("policy")]);
  const add = can(user, "admin") && (
    <LinkButton href="/agents/new" look="primary">
      New agent
    </LinkButton>
  );
  return (
    <>
      <PageHead title="Agents" action={add}>
        Who can call your tools, and what each one may do.
      </PageHead>
      <DraftNotice />
      {agents.length === 0 ? (
        <Card title="No agents yet">
          <p className="text-muted-foreground">Make one for each program that calls tools, for example Claude Code on your computer.</p>
        </Card>
      ) : (
        <Grid>
          {agents.map((a) => {
            const live = policy.agents.find((p) => p.id === a.id)?.published;
            return (
              <Cell key={a.id}>
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <h2 className="text-[22px] leading-tight font-semibold tracking-[-0.02em] break-words">
                      <Link href={`/agents/${a.slug}`}>{a.name}</Link>
                    </h2>
                    <p className="text-sm text-muted-foreground">{callers[a.caller_mode].label}</p>
                  </div>
                  {a.stopped ? <Pill tone="no">Stopped</Pill> : !live ? <Pill tone="wait">Not published</Pill> : live.mode === "SHADOW" ? <Pill tone="wait">Shadow mode</Pill> : <Pill tone="ok">Active</Pill>}
                </div>
                <Facts
                  rows={[
                    ["Packs", a.packs.join(", ") || "None, so it may do nothing"],
                    ["Limits", live?.limits?.join("; ") || "None"],
                  ]}
                />
                <div className="mt-auto">
                  <LinkButton href={`/agents/${a.slug}`}>Open</LinkButton>
                </div>
              </Cell>
            );
          })}
        </Grid>
      )}
      <p className="text-[13.5px] text-muted-foreground">In shadow mode, rules are only recorded and every call goes through.</p>
    </>
  );
}
