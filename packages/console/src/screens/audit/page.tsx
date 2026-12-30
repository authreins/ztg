import type { Metadata } from "next";
import { Button, LinkButton } from "../../components/button";
import { CallFacts } from "../../components/call-facts";
import { Select } from "../../components/field";
import { Icon } from "../../components/icon";
import { Time } from "../../components/time";
import { Arguments, Card, Empty, Outcome, PageHead, Pill, Rows } from "../../components/ui";
import { callTitle, newestAuditHref, outcome } from "../../lib/calls";
import { load, requireUser } from "../../lib/session";
import type { Agent, AuditRow } from "../../lib/types";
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
      <form className="grid items-end gap-3 sm:flex">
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
        <Empty icon="audit" title="There are no rows like this">
          Every call and every answer of a person becomes a row.
        </Empty>
      ) : (
        <Card>
          <Rows>
            {events.map((row) => {
              const { label, tone } = outcome(row);
              const { reservation } = row.event;
              return (
                <li key={row.seq} className="p-0!">
                  <details className="group">
                    <summary className="grid cursor-pointer list-none grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-4 px-4 py-3 transition-colors group-open:bg-canvas hover:bg-canvas focus-visible:-outline-offset-2 sm:grid-cols-[44px_auto_minmax(0,1fr)_auto_170px_auto] sm:px-6">
                      <span className="hidden font-mono text-[13px] text-muted-foreground sm:block">{row.seq}</span>
                      <Outcome tone={tone} className="size-8 rounded-[10px]" />
                      <span className="min-w-0">
                        <span className="block font-medium break-words tabular-nums">{callTitle({ ...row.event, amount_cents: reservation?.amount_cents, currency: reservation?.currency })}</span>
                        <span className="block text-[13.5px] text-muted-foreground">{row.agent}</span>
                      </span>
                      <Pill tone={tone}>{label}</Pill>
                      <span className="hidden text-right text-sm text-muted-foreground sm:block">
                        <Time at={row.event.occurred_at} />
                      </span>
                      <Icon name="chevron" className="hidden size-4 text-faint transition-transform group-open:rotate-90 sm:block" />
                    </summary>
                    <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-7 bg-canvas px-4 pt-3 pb-6 sm:px-6 lg:grid-cols-2">
                      <CallFacts row={row} />
                      {row.event.redacted_args !== undefined && <Arguments title={row.event.tool} value={row.event.redacted_args} />}
                    </div>
                  </details>
                </li>
              );
            })}
          </Rows>
        </Card>
      )}
      <div className="flex gap-2.5">
        {query.has("before") && <LinkButton href={newestAuditHref(query)}>Newest</LinkButton>}
        {next_before && <LinkButton href={`/audit?${older}`}>Older</LinkButton>}
      </div>
    </>
  );
}
