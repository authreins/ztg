import type { Metadata } from "next";
import Link from "next/link";
import { LinkButton } from "../../components/button";
import { Icon } from "../../components/icon";
import { Time } from "../../components/time";
import { Badge, Card, PageHead, Pill } from "../../components/ui";
import { can, load, requireUser } from "../../lib/session";
import type { Agent, ConnectorDetail, Connectors, Pack, Policy, Template, Version } from "../../lib/types";
import { CopyStarter, Publish, RollBack } from "./publish";
import { Simulate } from "./simulate";

export const metadata: Metadata = { title: "Policies" };

export default async function PoliciesPage() {
  const user = await requireUser();
  const admin = can(user, "admin");
  const [policy, { packs }, { templates }, { versions }, { agents }, { connectors }] = await Promise.all([
    load<Policy>("policy"),
    load<{ packs: Pack[] }>("packs"),
    load<{ templates: Template[] }>("pack-templates"),
    load<{ versions: Version[] }>("policy/versions"),
    load<{ agents: Agent[] }>("agents"),
    load<Connectors>("connectors"),
  ]);
  const details = await Promise.all(connectors.map((c) => load<ConnectorDetail>(`connectors/${c.slug}`)));
  const starters = templates.filter((t) => !packs.some((p) => p.name === t.name));
  return (
    <>
      <PageHead
        title="Policies"
        action={
          admin && (
            <LinkButton href="/policies/new">
              <Icon name="plus" className="size-4.5" />
              Write a pack
            </LinkButton>
          )
        }
      >
        Packs decide what an agent may do. What no rule allows is denied.
      </PageHead>
      <Publish policy={policy} admin={admin} />
      <section>
        <h2 className="mb-3.5 text-lg font-semibold tracking-[-0.015em]">Packs</h2>
        <ul className="grid grid-cols-[minmax(0,1fr)] gap-4 md:grid-cols-2 xl:grid-cols-3">
          {packs.map((p) => (
            <li key={p.name} className="relative flex flex-col gap-4 rounded-[20px] border border-border bg-card p-5 shadow-xs transition-shadow hover:shadow-card">
              <div className="flex items-start justify-between gap-3">
                <Badge icon="policies" />
                {p.update_available ? <Pill tone="wait">Newer version</Pill> : p.edited && <Pill>Edited</Pill>}
              </div>
              <div>
                <Link href={`/policies/${p.name}`} className="text-[17px] font-semibold tracking-[-0.01em] break-words after:absolute after:inset-0 after:rounded-[20px]">
                  {p.name}
                </Link>
                <p className="text-[14.5px] break-words text-muted-foreground">{p.agents.length > 0 ? `Used by ${p.agents.join(", ")}` : "No agent uses it"}</p>
              </div>
            </li>
          ))}
          {starters.map((t) => (
            <li key={t.name} className="flex flex-col gap-4 rounded-[20px] border border-dashed border-faint/50 p-5">
              <div className="flex items-start justify-between gap-3">
                <span className="grid size-11 place-items-center rounded-[14px] bg-canvas text-muted-foreground">
                  <Icon name="copy" className="size-5.5" />
                </span>
                {admin && <CopyStarter name={t.name} />}
              </div>
              <div>
                <p className="text-[17px] font-semibold tracking-[-0.01em] break-words">{t.name}</p>
                <p className="text-[14.5px] text-muted-foreground">Starter pack, not copied yet</p>
              </div>
            </li>
          ))}
        </ul>
      </section>
      <Simulate agents={agents.map((a) => a.slug)} connectors={details.map((c) => ({ slug: c.slug, tools: c.tool_list.map((t) => t.name) }))} changed={policy.changed} />
      {versions.length > 0 && (
        <Card title="Versions" hint="Every publish is kept, so you can go back.">
          <ol className="flex flex-col">
            {versions.map((v, i) => (
              <li key={v.version} className="group relative flex flex-wrap items-center gap-x-4 gap-y-2 pb-5 last:pb-0">
                <span aria-hidden="true" className="absolute top-9 bottom-0 left-4.5 w-px bg-border group-last:hidden" />
                <span aria-hidden="true" className={`grid size-9 place-items-center rounded-full text-sm font-semibold tabular-nums ${i === 0 ? "bg-primary text-white" : "bg-canvas text-muted-foreground"}`}>
                  {v.version}
                </span>
                <div className="min-w-0 flex-1 basis-52">
                  <p className="font-medium">
                    Version {v.version}
                    {v.restores ? `, brings back version ${v.restores}` : ""}
                  </p>
                  <p className="text-[13.5px] break-words text-muted-foreground">
                    <Time at={v.published_at} /> by {v.published_by}
                  </p>
                </div>
                {i === 0 ? <Pill tone="ok">Live</Pill> : admin && <RollBack version={v.version} />}
              </li>
            ))}
          </ol>
        </Card>
      )}
    </>
  );
}
