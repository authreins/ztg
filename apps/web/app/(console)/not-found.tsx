import { LinkButton } from "@/components/button";
import { PageHead } from "@/components/ui";

export default function NotFound() {
  return (
    <PageHead title="There is nothing here" action={<LinkButton href="/live">Go to Live</LinkButton>}>
      It may have been deleted, or the address is wrong.
    </PageHead>
  );
}
