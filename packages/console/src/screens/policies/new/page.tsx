import type { Metadata } from "next";
import { Note, PageHead } from "../../../components/ui";
import { can, requireUser } from "../../../lib/session";
import { Editor } from "../editor";

export const metadata: Metadata = { title: "Write a pack" };

const example = `version: 1
name: my-pack
connector: my-connector
rules:
  - id: reads
    category: access_surface
    effect: ALLOW
    tools: [name_of_a_tool]
`;

export default async function NewPackPage() {
  const user = await requireUser();
  return (
    <>
      <PageHead title="Write a pack" back={{ href: "/policies", label: "Policies" }}>
        Its name can’t change later. A pack does nothing until an agent uses it.
      </PageHead>
      {can(user, "admin") ? <Editor start={example} admin /> : <Note tone="wait">Only an admin can make a pack.</Note>}
    </>
  );
}
