import { Time } from "@/components/time";
import { Code, Facts } from "@/components/ui";
import type { AuditRow } from "@/lib/types";

const starts = { interactive: "A person at a keyboard", cron: "A schedule", webhook: "Another system" };

/** Everything that one row of the audit log says. */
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
  rows.push(["Row", mono(String(row.seq))], ["Hash", mono(row.hash)]);
  return (
    <div className="flex flex-col gap-4">
      <Facts rows={rows} />
      {event.redacted_args !== undefined && <Code className="max-h-80 overflow-y-auto">{JSON.stringify(event.redacted_args, null, 2)}</Code>}
    </div>
  );
}
