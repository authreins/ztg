import type { Metadata } from "next";
import { DraftNotice } from "@/components/draft-notice";
import { Start, Stop } from "@/components/kill-switch";
import { Surface } from "@/components/surface";
import { Card, Note, PageHead } from "@/components/ui";
import { can, load, requireUser, slug } from "@/lib/session";
import type { AgentDetail, Pack, Policy, Template, Token } from "@/lib/types";
import { AgentForm } from "../form";
import { ClearTaint, Tokens } from "./tokens";

type Props = { params: Promise<{ agent: string }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  return { title: (await params).agent };
}

export default async function AgentPage({ params }: Props) {
  const user = await requireUser();
  const name = slug((await params).agent);
  const [agent, { tokens }, policy, { packs }, { templates }] = await Promise.all([
    load<AgentDetail>(`agents/${name}`),
    load<{ tokens: Token[] }>(`agents/${name}/tokens`),
    load<Policy>("policy"),
    load<{ packs: Pack[] }>("packs"),
    load<{ templates: Template[] }>("pack-templates"),
  ]);
  const published = policy.agents.find((a) => a.id === agent.id)?.published;
  const names = packs.map((p) => p.name);
  const admin = can(user, "admin");
  const action = agent.stopped ? admin && <Start agent={agent.slug} /> : can(user, "approver") && <Stop agent={agent.slug} name={agent.name} />;
  return (
    <>
      <PageHead title={agent.name} back={{ href: "/agents", label: "Agents" }} action={action} />
      {agent.stopped && <Note tone="no">This agent is stopped. Every call it makes is refused.</Note>}
      <DraftNotice />
      {agent.tainted !== false && <ClearTaint agent={agent.slug} tainted={agent.tainted} admin={admin} />}
      <Card title="Connect it">
        <Tokens agent={agent} tokens={tokens} admin={admin} approver={can(user, "approver")} />
      </Card>
      <Card title="What it may do now">
        {published?.mode === "SHADOW" && <Note tone="wait">Shadow mode: these rules are only recorded. Every call goes through.</Note>}
        {published ? <Surface summary={published} /> : <p className="text-muted-foreground">Nothing. It is not part of the published policy yet.</p>}
      </Card>
      {admin && (
        <Card title="Settings">
          <AgentForm key={JSON.stringify([agent.name, agent.packs, agent.mode, agent.caller_mode, agent.max_token_ttl_seconds])} agent={agent} packs={names} starters={templates.map((t) => t.name).filter((t) => !names.includes(t))} />
        </Card>
      )}
    </>
  );
}
