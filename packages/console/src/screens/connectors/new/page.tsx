import type { Metadata } from "next";
import { Note, PageHead } from "../../../components/ui";
import { can, load, requireUser } from "../../../lib/session";
import type { Connectors, Profile } from "../../../lib/types";
import { ConnectorForm } from "../form";

export const metadata: Metadata = { title: "Add connector" };

export default async function NewConnectorPage() {
  const user = await requireUser();
  const [{ connectors, external_id }, { profiles }] = await Promise.all([load<Connectors>("connectors"), load<{ profiles: Profile[] }>("profiles")]);
  return (
    <>
      <PageHead title="Add connector" back={{ href: "/connectors", label: "Connectors" }} />
      {can(user, "admin") ? (
        <ConnectorForm taken={connectors.map((c) => c.slug)} profiles={profiles.filter((p) => p.kind === "mcp").map((p) => p.name)} externalID={external_id} />
      ) : (
        <Note tone="wait">Only an admin can add a connector.</Note>
      )}
    </>
  );
}
