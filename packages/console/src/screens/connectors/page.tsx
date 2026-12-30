import type { Metadata } from "next";
import Link from "next/link";
import { LinkButton } from "../../components/button";
import { DraftNotice } from "../../components/draft-notice";
import { Icon, type IconName } from "../../components/icon";
import { Empty, Letter, PageHead } from "../../components/ui";
import { keyPlace } from "../../lib/vaults";
import { can, load, requireUser } from "../../lib/session";
import type { Connectors } from "../../lib/types";
import { Status, toReview } from "./status";

export const metadata: Metadata = { title: "Connectors" };

export default async function ConnectorsPage() {
  const user = await requireUser();
  const { connectors } = await load<Connectors>("connectors");
  const add = can(user, "admin") && (
    <LinkButton href="/connectors/new" look="primary">
      <Icon name="plus" className="size-4.5" />
      Add connector
    </LinkButton>
  );
  return (
    <>
      <PageHead title="Connectors" action={connectors.length > 0 && add}>
        The tools your agents can reach. Keys stay in your vault.
      </PageHead>
      <DraftNotice />
      {connectors.length === 0 ? (
        <Empty icon="connectors" title="No connectors yet" action={add}>
          Add Stripe first: it takes an address and the place where your key is.
        </Empty>
      ) : (
        <div className="grid grid-cols-[minmax(0,1fr)] gap-4 md:grid-cols-2">
          {connectors.map((c) => {
            const { approved = 0 } = c.tools;
            const open = toReview(c);
            const facts: [IconName, string][] = [
              ["connectors", c.kind === "mcp" ? "MCP server" : "HTTP API"],
              ["key", keyPlace(c.secret)],
              ["shield", `${approved} ${approved === 1 ? "tool" : "tools"} approved${open > 0 ? `, ${open} to review` : ""}`],
            ];
            return (
              <article key={c.slug} className="relative flex flex-col gap-5 rounded-[22px] border border-border bg-card p-5 shadow-xs transition-shadow hover:shadow-card sm:p-6">
                <div className="flex items-start gap-4">
                  <Letter name={c.slug} className="size-12 rounded-2xl text-xl" />
                  <div className="min-w-0 flex-1">
                    <h2 className="text-xl leading-snug font-semibold tracking-[-0.02em] break-words">
                      <Link href={`/connectors/${c.slug}`} className="after:absolute after:inset-0 after:rounded-[22px]">
                        {c.slug}
                      </Link>
                    </h2>
                    <p className="text-[14.5px] break-all text-muted-foreground">{c.base_url.replace(/^https:\/\//, "")}</p>
                  </div>
                  <Status connector={c} />
                </div>
                <ul className="mt-auto flex flex-col gap-2 border-t border-border pt-4 text-[14.5px]">
                  {facts.map(([icon, text]) => (
                    <li key={icon} className="flex gap-2.5">
                      <Icon name={icon} className="mt-0.5 size-4.5 text-faint" />
                      <span className="min-w-0 break-words">{text}</span>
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
