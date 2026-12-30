import type { Metadata } from "next";
import { Note, PageHead } from "../../../components/ui";
import { can, load, requireUser } from "../../../lib/session";
import type { Pack, Template } from "../../../lib/types";
import { AgentForm } from "../form";

export const metadata: Metadata = { title: "New agent" };

export default async function NewAgentPage() {
  const user = await requireUser();
  const [{ packs }, { templates }] = await Promise.all([load<{ packs: Pack[] }>("packs"), load<{ templates: Template[] }>("pack-templates")]);
  const names = packs.map((p) => p.name);
  return (
    <>
      <PageHead title="New agent" back={{ href: "/agents", label: "Agents" }} />
      {can(user, "admin") ? <AgentForm packs={names} starters={templates.map((t) => t.name).filter((t) => !names.includes(t))} /> : <Note tone="wait">Only an admin can make an agent.</Note>}
    </>
  );
}
