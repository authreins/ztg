import type { Metadata } from "next";
import { Icon } from "@/components/icon";
import { Time } from "@/components/time";
import { Arguments, Card, Empty, Facts, Note, Outcome, PageHead, Pill, Rows, Stage, Tabs, Way } from "@/components/ui";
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
          { href: "/approvals", label: "Waiting", count: approvals.length, current: view !== "doubt" && view !== "closed" },
          { href: "/approvals?view=doubt", label: "No clear answer", count: calls.length, current: view === "doubt" },
          { href: "/approvals?view=closed", label: "Answered", current: view === "closed" },
        ]}
      />
      {/* The key drops what was said on another tab. */}
      <Answers key={String(view)}>{view === "doubt" ? <InDoubt calls={calls} mayDecide={mayDecide} /> : view === "closed" ? <Closed /> : <Waiting approvals={approvals} mayDecide={mayDecide} />}</Answers>
    </>
  );
}

function Waiting({ approvals, mayDecide }: { approvals: Approval[]; mayDecide: boolean }) {
  return (
    <>
      <Stage className="p-3 sm:p-8 lg:p-10">
        {approvals.length === 0 ? (
          <div className="flex min-h-80 flex-col items-center justify-center text-center">
            <span className="grid size-17 place-items-center rounded-[22px] bg-deep shadow-ticket ring-6 ring-white/20">
              <Icon name="check" className="size-7.5" />
            </span>
            <h2 className="mt-6 text-[26px] font-semibold tracking-[-0.03em]">Nobody is waiting</h2>
            <p className="mt-1 text-white">New requests show up here by themselves.</p>
          </div>
        ) : (
          <div className="mx-auto flex max-w-[960px] flex-col gap-5">
            {approvals.map((a) => (
              <article key={a.id} className="grid grid-cols-[minmax(0,1fr)] gap-x-9 gap-y-6 rounded-[24px] bg-card p-5 text-foreground shadow-ticket sm:p-8 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
                <div className="flex flex-col gap-6">
                  <CallHead call={a} />
                  <p className="flex items-start gap-3 text-[15px] break-words">
                    <Outcome tone="wait" className="size-8 rounded-lg" />
                    <span className="min-w-0 pt-1">
                      Held by the rule{(a.rule_ids?.length ?? 0) > 1 && "s"} <span className="font-mono text-[13px]">{a.rule_ids?.join(", ")}</span>
                    </span>
                  </p>
                  <div className="mt-auto">
                    <Decide id={a.id} asked={a.requested_at} expires={a.expires_at} title={callTitle(a)} mayDecide={mayDecide} />
                  </div>
                </div>
                <Sent call={a} title="What it wants to send to" />
              </article>
            ))}
          </div>
        )}
      </Stage>
      <p className="text-sm text-muted-foreground">An approval covers this exact call, once. If the agent changes anything, it has to ask again.</p>
    </>
  );
}

function CallHead({ call }: { call: Call }) {
  return (
    <div>
      <Way from={call.agent} to={call.connector} />
      <h2 className="mt-4 text-[34px] leading-[1.1] font-semibold tracking-[-0.04em] break-words tabular-nums sm:text-[44px]">{callTitle(call)}</h2>
      {call.human && <p className="mt-1.5 break-words text-muted-foreground">Asked for {call.human}</p>}
    </div>
  );
}

function Sent({ call, title }: { call: Call; title: string }) {
  return (
    <div className="flex min-w-0 flex-col gap-2.5">
      <h3 className="text-sm break-words text-muted-foreground">
        {title} <span className="font-mono text-[13px] text-foreground">{call.tool}</span>
      </h3>
      <Arguments value={call.redacted_args} />
    </div>
  );
}

function InDoubt({ calls, mayDecide }: { calls: CallInDoubt[]; mayDecide: boolean }) {
  if (calls.length === 0) {
    return (
      <Empty icon="shield" title="Every call has a clear answer">
        If a vendor’s answer never arrives, the call waits here until you say whether it went through.
      </Empty>
    );
  }
  return (
    <>
      <Note tone="wait">
        <p className="font-medium">These calls may or may not have gone through. Look each one up at the vendor first.</p>
        <p className="mt-1">Where the vendor takes idempotency keys, you can find it by ZTG’s key. Stripe’s MCP server takes none, so look for the payment there. Until you settle it, the amount stays counted and the agent can’t repeat the call.</p>
      </Note>
      {calls.map((c) => (
        <Card key={c.id}>
          <div className="grid grid-cols-[minmax(0,1fr)] gap-x-9 gap-y-6 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
            <div className="flex flex-col gap-6">
              <CallHead call={c} />
              <Facts
                rows={[
                  ["Sent", c.sent_at ? <Time key="t" at={c.sent_at} /> : "Unknown"],
                  ["ZTG’s key", <span key="k" className="font-mono text-[13px] break-all">{c.idempotency_key}</span>],
                ]}
              />
              {mayDecide && (
                <div className="mt-auto">
                  <Settle id={c.id} title={callTitle(c)} />
                </div>
              )}
            </div>
            <Sent call={c} title="What it sent to" />
          </div>
        </Card>
      ))}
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
      <Empty icon="clock" title="Nothing was answered yet">
        Requests move here once somebody answers them, or when their time is up.
      </Empty>
    );
  }
  return (
    <Card>
      <Rows>
        {approvals.map((a) => (
          <li key={a.id} className="flex flex-wrap items-center gap-x-4 gap-y-2.5">
            <Outcome tone={ends[a.status].tone} />
            <div className="min-w-0 flex-1 basis-52">
              <p className="font-medium break-words tabular-nums">{callTitle(a)}</p>
              <p className="text-[13.5px] text-muted-foreground">
                {a.agent}, asked <Time at={a.requested_at} />
                {a.decided_by && `, answered by ${a.decided_by}`}
              </p>
            </div>
            <Pill tone={ends[a.status].tone}>{ends[a.status].label}</Pill>
          </li>
        ))}
      </Rows>
    </Card>
  );
}
