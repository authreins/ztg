import type { Metadata } from "next";
import { DraftNotice } from "@/components/draft-notice";
import { Card, Facts, PageHead } from "@/components/ui";
import { keyPlace } from "@/lib/connectors";
import { can, load, requireUser, slug } from "@/lib/session";
import type { ConnectorDetail, Connectors, Profile } from "@/lib/types";
import { ConnectorForm } from "../form";
import { DeleteConnector, Tools } from "./tools";

type Props = { params: Promise<{ connector: string }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  return { title: (await params).connector };
}

export default async function ConnectorPage({ params }: Props) {
  const user = await requireUser();
  const name = slug((await params).connector);
  const [connector, { aws_external_id }, { profiles }] = await Promise.all([load<ConnectorDetail>(`connectors/${name}`), load<Connectors>("connectors"), load<{ profiles: Profile[] }>("profiles")]);
  const admin = can(user, "admin");
  return (
    <>
      <PageHead title={connector.slug} back={{ href: "/connectors", label: "Connectors" }}>
        {connector.base_url}
      </PageHead>
      <DraftNotice />
      <Tools connector={connector} admin={admin} />
      <Card title="Settings">
        <Facts
          rows={[
            ["Kind", connector.kind === "mcp" ? "MCP server" : "HTTP API"],
            ["Key", keyPlace(connector.secret)],
            ["Profile", connector.profile || "None"],
          ]}
        />
        {admin && (
          <>
            <details className="border-t border-border pt-4">
              <summary className="cursor-pointer font-medium">Change the address or the key</summary>
              <div className="mt-5">
                <ConnectorForm connector={connector} taken={[]} profiles={profiles.filter((p) => p.kind === connector.kind).map((p) => p.name)} externalID={aws_external_id} />
              </div>
            </details>
            <div className="border-t border-border pt-4">
              <DeleteConnector name={connector.slug} />
            </div>
          </>
        )}
      </Card>
    </>
  );
}
