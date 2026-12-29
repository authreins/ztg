import type { Metadata } from "next";
import Link from "next/link";
import { LinkButton } from "@/components/button";
import { DraftNotice } from "@/components/draft-notice";
import { Card, Cell, Facts, Grid, PageHead, Pill } from "@/components/ui";
import { keyPlace } from "@/lib/connectors";
import { can, load, requireUser } from "@/lib/session";
import type { Connectors } from "@/lib/types";

export const metadata: Metadata = { title: "Connectors" };

export default async function ConnectorsPage() {
  const user = await requireUser();
  const { connectors } = await load<Connectors>("connectors");
  const add = can(user, "admin") && (
    <LinkButton href="/connectors/new" look="primary">
      Add connector
    </LinkButton>
  );
  return (
    <>
      <PageHead title="Connectors" action={add}>
        The tools your agents can reach. Keys stay in your vault.
      </PageHead>
      <DraftNotice />
      {connectors.length === 0 ? (
        <Card title="No connectors yet">
          <p className="text-muted-foreground">Add Stripe first: it takes an address and the place where your key is.</p>
        </Card>
      ) : (
        <Grid>
          {connectors.map((c) => {
            const { approved = 0, quarantined = 0, changed = 0 } = c.tools;
            const open = quarantined + changed;
            return (
              <Cell key={c.slug}>
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <h2 className="text-[22px] leading-tight font-semibold tracking-[-0.02em] break-words">
                      <Link href={`/connectors/${c.slug}`}>{c.slug}</Link>
                    </h2>
                    <p className="text-sm break-all text-muted-foreground">{c.base_url}</p>
                  </div>
                  {approved === 0 ? <Pill tone="wait">Not finished</Pill> : open > 0 ? <Pill tone="wait">{open} to review</Pill> : <Pill tone="ok">Ready</Pill>}
                </div>
                <Facts
                  rows={[
                    ["Kind", c.kind === "mcp" ? "MCP server" : "HTTP API"],
                    ["Key", keyPlace(c.secret)],
                    ["Tools", `${approved} approved${open > 0 ? `, ${open} to review` : ""}`],
                  ]}
                />
                <div className="mt-auto">
                  <LinkButton href={`/connectors/${c.slug}`}>{open > 0 || approved === 0 ? "Review the tools" : "Open"}</LinkButton>
                </div>
              </Cell>
            );
          })}
        </Grid>
      )}
    </>
  );
}
