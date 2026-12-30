import { Pill } from "../../components/ui";
import type { Connector } from "../../lib/types";

/** How many of its tools somebody still has to look at. */
export const toReview = ({ tools: { quarantined = 0, changed = 0 } }: Connector) => quarantined + changed;

export function Status({ connector }: { connector: Connector }) {
  const open = toReview(connector);
  if (!connector.tools.approved) return <Pill tone="wait">Not finished</Pill>;
  return open > 0 ? <Pill tone="wait">{open} to review</Pill> : <Pill tone="ok">Ready</Pill>;
}
