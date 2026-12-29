import type { Metadata } from "next";
import { Time } from "@/components/time";
import { Card, Cell, Code, Facts, Grid, PageHead, Pill, Tabs } from "@/components/ui";
import { callTitle, type Tone } from "@/lib/calls";
import { can, load, requireUser } from "@/lib/session";
import type { Approval, ApprovalState, Call, CallInDoubt } from "@/lib/types";
import { Answers, Decide, Settle } from "./decide";

export const metadata: Metadata = { title: "Approvals" };

type Props = { searchParams: Promise<{ view?: string | string[] }> };

export default async function ApprovalsPage({ searchParams }: Props) {
  const user = await requireUser();
  const { view } = await searchParams;
  const [{ approvals }, { calls }] = await Promise.all([load<{ approvals: Approval[] }>("approvals?view=pending"), load<{ calls: CallInDoubt[] }>("calls-in-doubt")]);
  const mayDecide = can(user, "approver");
  return (
    <>
      <PageHead title="Approvals">Calls that wait for you. If nobody answers in time, the call is denied.</PageHead>
      <Tabs
        label="Approvals"
        items={[
          { href: "/approvals", label: `Waiting (${approvals.length})`, current: view !== "doubt" && view !== "closed" },
          { href: "/approvals?view=doubt", label: `No clear answer (${calls.length})`, current: view === "doubt" },
          { href: "/approvals?view=closed", label: "Answered", current: view === "closed" },
        ]}
      />
      {/* The key drops what was said on another tab. */}
      <Answers key={String(view)}>{view === "doubt" ? <InDoubt calls={calls} mayDecide={mayDecide} /> : view === "closed" ? <Closed /> : <Waiting approvals={approvals} mayDecide={mayDecide} />}</Answers>
    </>
  );
}

function Waiting({ approvals, mayDecide }: { approvals: Approval[]; mayDecide: boolean }) {
  if (approvals.length === 0) {
    return (
      <Card title="Nobody is waiting">
        <p className="text-muted-foreground">New requests show up here by themselves.</p>
      </Card>
    );
  }
  return (
    <>
      <Grid className="md:grid-cols-2 xl:grid-cols-3">
        {approvals.map((a) => (
          <Cell key={a.id}>
            <CallHead call={a} />
            <Rules call={a} />
            <Code className="flex-1">{JSON.stringify(a.redacted_args, null, 2)}</Code>
            <Decide id={a.id} expires={a.expires_at} title={callTitle(a)} mayDecide={mayDecide} />
          </Cell>
        ))}
      </Grid>
      <p className="text-[13.5px] text-muted-foreground">An approval covers this exact call, once. If the agent changes anything, it has to ask again.</p>
    </>
  );
}

function CallHead({ call }: { call: Call }) {
  return (
    <div>
      <h2 className="text-[22px] leading-tight font-semibold tracking-[-0.02em] break-words tabular-nums">{callTitle(call)}</h2>
      <p className="mt-1 text-sm break-words text-muted-foreground">
        {call.agent}
        {call.human && ` for ${call.human}`}, <span className="font-mono text-[13px]">{call.tool}</span> on {call.connector}
      </p>
    </div>
  );
}

function Rules({ call }: { call: Call }) {
  return (
    <p className="rounded-[14px] bg-wait-soft px-4 py-3 text-[14.5px] break-words">
      Held by the rule{(call.rule_ids?.length ?? 0) > 1 && "s"} <span className="font-mono text-[13px]">{call.rule_ids?.join(", ")}</span>
    </p>
  );
}

function InDoubt({ calls, mayDecide }: { calls: CallInDoubt[]; mayDecide: boolean }) {
  return (
    <>
      <p className="max-w-[720px] text-muted-foreground">
        The vendor gave no clear answer, so these calls may or may not have gone through. Look each one up at the vendor first. Where the vendor takes idempotency keys, you can find it by ZTG’s key; Stripe’s MCP server takes none, so look for the payment there. Until you settle it, the amount stays counted and the agent can’t repeat the call.
      </p>
      {calls.length === 0 ? (
        <Card title="Every call has a clear answer">
          <p className="text-muted-foreground">There is nothing to settle.</p>
        </Card>
      ) : (
        <Grid>
          {calls.map((c) => (
            <Cell key={c.id}>
              <CallHead call={c} />
              <Facts
                rows={[
                  ["Sent", c.sent_at ? <Time key="t" at={c.sent_at} /> : "Unknown"],
                  ["ZTG’s key", <span key="k" className="font-mono text-[13px]">{c.idempotency_key}</span>],
                ]}
              />
              <Code className="flex-1">{JSON.stringify(c.redacted_args, null, 2)}</Code>
              {mayDecide && <Settle id={c.id} title={callTitle(c)} />}
            </Cell>
          ))}
        </Grid>
      )}
    </>
  );
}

const ends: Record<ApprovalState, { label: string; tone: Tone }> = {
  PENDING: { label: "Waiting", tone: "wait" },
  APPROVED: { label: "Approved, not used yet", tone: "ok" },
  CONSUMED: { label: "Approved and used", tone: "ok" },
  DENIED: { label: "Denied", tone: "no" },
  EXPIRED: { label: "Nobody answered", tone: "plain" },
};

async function Closed() {
  const { approvals } = await load<{ approvals: Approval[] }>("approvals?view=closed");
  if (approvals.length === 0) {
    return (
      <Card title="Nothing was answered yet">
        <p className="text-muted-foreground">Requests move here once somebody answers them, or when their time is up.</p>
      </Card>
    );
  }
  return (
    <ul className="overflow-clip rounded-[22px] border border-border bg-card">
      {approvals.map((a) => (
        <li key={a.id} className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4.5 py-3.5 first:border-0 sm:px-6">
          <div className="min-w-0">
            <p className="font-medium break-words tabular-nums">{callTitle(a)}</p>
            <p className="text-[13px] text-muted-foreground">
              {a.agent}, asked <Time at={a.requested_at} />
              {a.decided_by && `, answered by ${a.decided_by}`}
            </p>
          </div>
          <Pill tone={ends[a.status].tone}>{ends[a.status].label}</Pill>
        </li>
      ))}
    </ul>
  );
}
