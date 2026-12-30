import { Pill } from "../../components/ui";
import type { Agent, Summary } from "../../lib/types";

export function Status({ agent, published }: { agent: Agent; published: Summary | null | undefined }) {
  if (agent.stopped) return <Pill tone="no">Stopped</Pill>;
  if (!published) return <Pill tone="wait">Not published</Pill>;
  return published.mode === "SHADOW" ? <Pill tone="wait">Shadow mode</Pill> : <Pill tone="ok">Active</Pill>;
}
