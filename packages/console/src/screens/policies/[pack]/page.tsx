import type { Metadata } from "next";
import { DraftNotice } from "../../../components/draft-notice";
import { Badge, PageHead } from "../../../components/ui";
import { can, load, requireUser, slug } from "../../../lib/session";
import type { Pack, Template } from "../../../lib/types";
import { Editor } from "../editor";

type Props = { params: Promise<{ pack: string }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  return { title: (await params).pack };
}

export default async function PackPage({ params }: Props) {
  const user = await requireUser();
  const [pack, { templates }] = await Promise.all([load<Pack>(`packs/${slug((await params).pack)}`), load<{ templates: Template[] }>("pack-templates")]);
  return (
    <>
      <PageHead title={pack.name} back={{ href: "/policies", label: "Policies" }} icon={<Badge icon="policies" className="size-14 rounded-[18px]" />}>
        {pack.agents.length > 0 ? `Used by ${pack.agents.join(", ")}.` : "No agent uses it."}
      </PageHead>
      <DraftNotice />
      <Editor pack={pack} start={pack.source_yaml} latest={pack.update_available ? templates.find((t) => t.name === pack.template)?.source_yaml : undefined} admin={can(user, "admin")} />
    </>
  );
}
