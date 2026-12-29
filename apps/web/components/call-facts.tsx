import { Time } from "@/components/time";
import { Facts } from "@/components/ui";
import type { AuditRow } from "@/lib/types";

const starts = { interactive: "A person at a keyboard", cron: "A schedule", webhook: "Another system" };

/** Everything that one row of the audit log says, except the arguments. */
export function CallFacts({ row }: { row: AuditRow }) {
  const { event } = row;
  const mono = (text: string) => <span className="font-mono text-[13px]">{text}</span>;
  const rows: [string, React.ReactNode][] = [
    ["Time", <Time key="t" at={event.occurred_at} />],
    ["Agent", event.human_sub ? `${row.agent} for ${event.human_sub}` : row.agent],
    ["Tool", mono(event.tool)],
    ["Connector", event.connector || "None"],
    ["Started by", starts[event.trigger]],
    ["Rules", event.rule_ids?.length ? mono(event.rule_ids.join(", ")) : "None"],
    ["Policy", event.policy_version > 0 ? `Version ${event.policy_version}` : "None was read"],
  ];
  if (event.deny_status) rows.push(["Code", mono(event.deny_status)]);
  if (row.decided_by) rows.push(["Answered by", row.decided_by]);
  rows.push(["Row", mono(String(row.seq))], ["Hash", <span key="h" className="font-mono text-[13px] break-all">{row.hash}</span>]);
  return <Facts rows={rows} />;
}
