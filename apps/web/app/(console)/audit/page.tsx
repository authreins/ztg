import type { Metadata } from "next";
import { Button, LinkButton } from "@/components/button";
import { CallFacts } from "@/components/call-facts";
import { Select } from "@/components/field";
import { Time } from "@/components/time";
import { Card, PageHead, Pill } from "@/components/ui";
import { callTitle, outcome } from "@/lib/calls";
import { load, requireUser } from "@/lib/session";
import type { Agent, AuditRow } from "@/lib/types";
import { Verify } from "./verify";

export const metadata: Metadata = { title: "Audit" };

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

const decisions = { ALLOW: "Allowed", REQUIRE_APPROVAL: "Held for approval", DENY: "Denied" };

export default async function AuditPage({ searchParams }: Props) {
  await requireUser();
  const asked = await searchParams;
  // Only what the API takes, so that a wrong address shows everything instead of an error.
  const query = new URLSearchParams();
  const pick = (name: string, valid: RegExp) => {
    const value = asked[name];
    if (typeof value === "string" && valid.test(value)) query.set(name, value);
  };
  pick("agent", /^[a-z0-9-]{1,63}$/);
  pick("decision", /^(ALLOW|DENY|REQUIRE_APPROVAL)$/);
  pick("before", /^[1-9][0-9]{0,17}$/);
  const [{ events, next_before }, { agents }] = await Promise.all([load<{ events: AuditRow[]; next_before?: number }>(`audit?${query}`), load<{ agents: Agent[] }>("agents")]);
  const older = new URLSearchParams(query);
  older.set("before", String(next_before));
  return (
    <>
      <PageHead title="Audit log">What was asked, which rule answered, and how it ended.</PageHead>
      <Verify />
      <form className="flex flex-wrap items-end gap-3">
        <Select name="agent" label="Agent" defaultValue={query.get("agent") ?? ""} className="sm:w-56">
          <option value="">All</option>
          {agents.map((a) => (
            <option key={a.slug} value={a.slug}>
              {a.name}
            </option>
          ))}
        </Select>
        <Select name="decision" label="Decision" defaultValue={query.get("decision") ?? ""} className="sm:w-56">
          <option value="">All</option>
          {Object.entries(decisions).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </Select>
        <Button type="submit" className="min-h-11.5">
          Show
        </Button>
      </form>
      {events.length === 0 ? (
        <Card>
          <p className="text-muted-foreground">There are no rows like this.</p>
        </Card>
      ) : (
        <ul className="overflow-clip rounded-[22px] border border-border bg-card">
          {events.map((row) => {
            const { label, tone } = outcome(row);
            const { reservation } = row.event;
            return (
              <li key={row.seq} className="border-t border-border first:border-0">
                <details className="group">
                  <summary className="grid cursor-pointer list-none grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3.5 px-4 py-3 group-open:bg-muted hover:bg-muted focus-visible:-outline-offset-2 sm:grid-cols-[64px_170px_minmax(0,1fr)_auto] sm:px-6">
                    <span className="hidden font-mono text-[13px] text-muted-foreground sm:block">{row.seq}</span>
                    <span className="hidden text-sm text-muted-foreground sm:block">
                      <Time at={row.event.occurred_at} />
                    </span>
                    <span className="min-w-0">
                      <span className="block font-medium break-words tabular-nums">{callTitle({ ...row.event, amount_cents: reservation?.amount_cents, currency: reservation?.currency })}</span>
                      <span className="block text-[13px] text-muted-foreground">{row.agent}</span>
                    </span>
                    <Pill tone={tone}>{label}</Pill>
                  </summary>
                  <div className="px-4 py-5 sm:px-6">
                    <CallFacts row={row} />
                  </div>
                </details>
              </li>
            );
          })}
        </ul>
      )}
      <div className="flex gap-2.5">
        {query.has("before") && <LinkButton href="/audit">Newest</LinkButton>}
        {next_before && <LinkButton href={`/audit?${older}`}>Older</LinkButton>}
      </div>
    </>
  );
}
