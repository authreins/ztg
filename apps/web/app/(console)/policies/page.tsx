import type { Metadata } from "next";
import Link from "next/link";
import { LinkButton } from "@/components/button";
import { Time } from "@/components/time";
import { Card, PageHead, Pill } from "@/components/ui";
import { can, load, requireUser } from "@/lib/session";
import type { Agent, ConnectorDetail, Connectors, Pack, Policy, Template, Version } from "@/lib/types";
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
      <PageHead title="Policies" action={admin && <LinkButton href="/policies/new">Write a pack</LinkButton>}>
        Packs decide what an agent may do. What no rule allows is denied.
      </PageHead>
      <Publish policy={policy} admin={admin} />
      <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <Card title="Packs">
          <ul className="-mx-4.5 -mb-4.5 sm:-mx-6 sm:-mb-6">
            {packs.map((p) => (
              <li key={p.name} className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4.5 py-3.5 sm:px-6">
                <div className="min-w-0">
                  <Link href={`/policies/${p.name}`} className="font-medium break-words">
                    {p.name}
                  </Link>
                  <p className="text-[13px] text-muted-foreground">{p.agents.length > 0 ? `Used by ${p.agents.join(", ")}` : "No agent uses it"}</p>
                </div>
                <div className="flex items-center gap-2.5">
                  {p.update_available ? <Pill tone="wait">Newer version</Pill> : p.edited && <Pill>Edited</Pill>}
                  <LinkButton href={`/policies/${p.name}`}>{admin ? "Edit" : "Read"}</LinkButton>
                </div>
              </li>
            ))}
            {starters.map((t) => (
              <li key={t.name} className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4.5 py-3.5 sm:px-6">
                <div className="min-w-0">
                  <p className="font-medium break-words">{t.name}</p>
                  <p className="text-[13px] text-muted-foreground">Starter pack, not copied yet</p>
                </div>
                {admin && <CopyStarter name={t.name} />}
              </li>
            ))}
          </ul>
        </Card>
        <Simulate agents={agents.map((a) => a.slug)} connectors={details.map((c) => ({ slug: c.slug, tools: c.tool_list.map((t) => t.name) }))} changed={policy.changed} />
      </div>
      {versions.length > 0 && (
        <Card title="Versions">
          <ul className="-mx-4.5 -mb-4.5 sm:-mx-6 sm:-mb-6">
            {versions.map((v, i) => (
              <li key={v.version} className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4.5 py-3.5 sm:px-6">
                <div>
                  <p className="font-medium">
                    Version {v.version}
                    {v.restores ? `, brings back version ${v.restores}` : ""}
                  </p>
                  <p className="text-[13px] text-muted-foreground">
                    <Time at={v.published_at} /> by {v.published_by}
                  </p>
                </div>
                {i === 0 ? <Pill tone="ok">Live</Pill> : admin && <RollBack version={v.version} />}
              </li>
            ))}
          </ul>
        </Card>
      )}
    </>
  );
}
