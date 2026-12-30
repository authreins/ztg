import type { Metadata } from "next";
import { DraftNotice } from "../../../components/draft-notice";
import { Card, Facts, Letter, PageHead, Tabs } from "../../../components/ui";
import { keyPlace } from "../../../lib/vaults";
import { can, load, requireUser, slug } from "../../../lib/session";
import type { ConnectorDetail, Connectors, Profile } from "../../../lib/types";
import { ConnectorForm } from "../form";
import { Status, toReview } from "../status";
import { DeleteConnector, Tools } from "./tools";

type Props = { params: Promise<{ connector: string }>; searchParams: Promise<{ view?: string | string[] }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  return { title: (await params).connector };
}

export default async function ConnectorPage({ params, searchParams }: Props) {
  const user = await requireUser();
  const name = slug((await params).connector);
  const settings = (await searchParams).view === "settings";
  const [connector, { external_id }, { profiles }] = await Promise.all([load<ConnectorDetail>(`connectors/${name}`), load<Connectors>("connectors"), load<{ profiles: Profile[] }>("profiles")]);
  const admin = can(user, "admin");
  const here = `/connectors/${connector.slug}`;
  return (
    <>
      <PageHead title={connector.slug} back={{ href: "/connectors", label: "Connectors" }} icon={<Letter name={connector.slug} className="size-14 rounded-[18px] text-2xl" />} status={<Status connector={connector} />}>
        {connector.base_url}
      </PageHead>
      <DraftNotice />
      <Tabs
        label={connector.slug}
        items={[
          { href: here, label: "Tools", count: toReview(connector), current: !settings },
          { href: `${here}?view=settings`, label: "Settings", current: settings },
        ]}
      />
      {settings ? (
        <>
          <Card title="How ZTG reaches it">
            <Facts
              rows={[
                ["Kind", connector.kind === "mcp" ? "MCP server" : "HTTP API"],
                ["Address", connector.base_url],
                ["Key", keyPlace(connector.secret)],
                ["Profile", connector.profile || "None"],
              ]}
            />
          </Card>
          {admin && (
            <>
              <ConnectorForm connector={connector} taken={[]} profiles={profiles.filter((p) => p.kind === connector.kind).map((p) => p.name)} externalID={external_id} />
              <Card title="Delete it" hint="Agents lose its tools when you publish the policy next." action={<DeleteConnector name={connector.slug} />} />
            </>
          )}
        </>
      ) : (
        <Tools connector={connector} admin={admin} />
      )}
    </>
  );
}
