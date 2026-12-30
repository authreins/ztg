import { LinkButton } from "../components/button";
import { Empty } from "../components/ui";

export default function NotFound() {
  return (
    <Empty
      icon="alert"
      title="There is nothing here"
      action={
        <LinkButton href="/live" look="primary">
          Go to Live
        </LinkButton>
      }
    >
      It may have been deleted, or the address is wrong.
    </Empty>
  );
}
