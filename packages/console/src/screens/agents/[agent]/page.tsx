import type { Metadata } from "next";
import { DraftNotice } from "../../../components/draft-notice";
import { Start, Stop } from "../../../components/kill-switch";
import { Surface } from "../../../components/surface";
import { Badge, Empty, Note, PageHead, Tabs } from "../../../components/ui";
import { can, load, requireUser, slug } from "../../../lib/session";
import type { AgentDetail, Pack, Policy, Template, Token } from "../../../lib/types";
import { callers } from "../callers";
import { AgentForm } from "../form";
import { Status } from "../status";
import { ClearTaint, Tokens } from "./tokens";

type Props = { params: Promise<{ agent: string }>; searchParams: Promise<{ view?: string | string[] }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  return { title: (await params).agent };
}

export default async function AgentPage({ params, searchParams }: Props) {
  const user = await requireUser();
  const name = slug((await params).agent);
  const { view } = await searchParams;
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
  const here = `/agents/${agent.slug}`;
  const connect = view === "connect";
  const settings = view === "settings" && admin;
  return (
    <>
      <PageHead title={agent.name} back={{ href: "/agents", label: "Agents" }} icon={<Badge icon="agents" className="size-14 rounded-[18px]" />} status={<Status agent={agent} published={published} />} action={action}>
        {callers[agent.caller_mode].label}
      </PageHead>
      {agent.stopped && <Note tone="no">This agent is stopped. Every call it makes is refused.</Note>}
      <DraftNotice />
      {agent.tainted !== false && <ClearTaint agent={agent.slug} tainted={agent.tainted} admin={admin} />}
      <Tabs
        label={agent.name}
        items={[
          { href: here, label: "What it may do", current: !connect && !settings },
          { href: `${here}?view=connect`, label: "Connect it", current: connect },
          ...(admin ? [{ href: `${here}?view=settings`, label: "Settings", current: settings }] : []),
        ]}
      />
      {connect ? (
        <Tokens agent={agent} tokens={tokens} admin={admin} approver={can(user, "approver")} />
      ) : settings ? (
        <AgentForm key={JSON.stringify([agent.name, agent.packs, agent.mode, agent.caller_mode, agent.max_token_ttl_seconds])} agent={agent} packs={names} starters={templates.map((t) => t.name).filter((t) => !names.includes(t))} />
      ) : (
        <>
          {published?.mode === "SHADOW" && <Note tone="wait">Shadow mode: these rules are only recorded. Every call goes through.</Note>}
          {published ? (
            <Surface summary={published} />
          ) : (
            <Empty icon="shield" title="It may do nothing yet">
              This agent is not part of the published policy, so every call it makes is denied.
            </Empty>
          )}
        </>
      )}
    </>
  );
}
