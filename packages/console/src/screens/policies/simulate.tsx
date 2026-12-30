"use client";

import { useState, type SubmitEvent } from "react";
import { Button } from "../../components/button";
import { Field, Select, TextArea } from "../../components/field";
import { Mark } from "../../components/logo";
import { Card, Note, Outcome, Problem } from "../../components/ui";
import { send, type ApiError } from "../../lib/api";
import type { Simulated, Simulation } from "../../lib/types";

const refund = JSON.stringify({ payment_intent: "pi_123", amount: 25000 }, null, 2);
const samples: Record<string, { tool: string; args: string }> = {
  stripe: { tool: "stripe_api_write", args: JSON.stringify({ stripe_api_operation_id: "PostRefunds", parameters: JSON.parse(refund) }, null, 2) },
  "stripe-api": { tool: "create_refund", args: refund },
};

export function Simulate({ agents, connectors, changed }: { agents: string[]; connectors: { slug: string; tools: string[] }[]; changed: boolean }) {
  const first = (connectors.find((c) => c.slug in samples) ?? connectors[0])?.slug ?? "";
  const [connector, setConnector] = useState(first);
  const [tool, setTool] = useState(samples[first]?.tool ?? "");
  const [args, setArgs] = useState(samples[first]?.args ?? "{}");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [answer, setAnswer] = useState<Simulated | null>(null);

  if (agents.length === 0 || connectors.length === 0) {
    return (
      <Card title="Try a call">
        <p className="text-muted-foreground">With a connector and an agent, you can see here what the rules would say to a call. Nothing is sent.</p>
      </Card>
    );
  }

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    let parsed: unknown;
    try {
      parsed = JSON.parse(args);
    } catch (e) {
      setAnswer(null);
      setError({ code: "BAD_JSON", message: `The arguments are not valid JSON: ${e instanceof Error ? e.message : ""}` });
      return;
    }
    setBusy(true);
    setError(null);
    const result = await send<Simulated>("POST", "policy/simulate", { agent: form.get("agent"), connector, tool: tool.trim(), args: parsed, trigger: form.get("sim_trigger"), groups: [], tainted: form.get("tainted") === "on" });
    setBusy(false);
    setAnswer(result.ok ? result.data : null);
    if (!result.ok) setError(result.error);
  }

  return (
    <section className="grid grid-cols-[minmax(0,1fr)] overflow-clip rounded-[20px] border border-border bg-card shadow-xs lg:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)]">
      {/* An old answer must not stand next to a changed question. */}
      <form method="post" onSubmit={submit} onChange={() => setAnswer(null)} className="flex flex-col gap-4.5 p-5 sm:p-7">
        <div>
          <h2 className="text-lg font-semibold tracking-[-0.015em]">Try a call</h2>
          <p className="text-[14.5px] text-muted-foreground">Nothing is sent. Limits that are used up already don’t count here.</p>
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          <Select name="agent" label="Agent">
            {agents.map((a) => (
              <option key={a}>{a}</option>
            ))}
          </Select>
          <Select
            name="connector"
            label="Connector"
            value={connector}
            onChange={(event) => {
              const slug = event.target.value;
              setConnector(slug);
              setTool(samples[slug]?.tool ?? "");
              setArgs(samples[slug]?.args ?? "{}");
            }}
          >
            {connectors.map((c) => (
              <option key={c.slug}>{c.slug}</option>
            ))}
          </Select>
          <Field name="tool" label="Tool" list="tools" value={tool} onChange={(event) => setTool(event.target.value)} autoComplete="off" className="font-mono text-[14px]" />
          <Select name="sim_trigger" label="Started by">
            <option value="interactive">A person</option>
            <option value="cron">A schedule</option>
            <option value="webhook">Another system</option>
          </Select>
        </div>
        <datalist id="tools">
          {connectors
            .find((c) => c.slug === connector)
            ?.tools.map((t) => (
              <option key={t} value={t} />
            ))}
        </datalist>
        <TextArea name="args" label="Arguments" hint="JSON. Stripe counts amounts in cents, so 25000 is $250.00." rows={7} value={args} onChange={(event) => setArgs(event.target.value)} />
        <div className="flex flex-wrap items-center justify-between gap-x-5 gap-y-4">
          <label className="flex min-h-10 cursor-pointer items-center gap-3 text-[14.5px]">
            <input type="checkbox" name="tainted" className="size-4.5 accent-primary" />
            The agent just read untrusted content
          </label>
          <Button type="submit" look="primary" disabled={busy}>
            See what happens
          </Button>
        </div>
      </form>
      <div role="status" className="flex flex-col glow-middle justify-center gap-3 border-t border-border p-5 sm:p-7 lg:border-t-0 lg:border-l">
        <Problem error={error} />
        {answer?.problem && <Note tone="no">{answer.problem}</Note>}
        {answer && <Verdict when="Live now" result={answer.published} none="Denied, because no policy is published for this agent yet." />}
        {answer && changed && <Verdict when="After you publish" result={answer.draft} none="Unknown, because the draft can’t be published." />}
        {!answer && !error && (
          <div className="flex flex-col items-center py-6 text-center text-muted-foreground">
            <span className="grid size-14 place-items-center rounded-2xl bg-card text-primary shadow-card ring-1 ring-border">
              <Mark className="size-6.5" />
            </span>
            <p className="mt-4">The gate’s answer shows up here.</p>
          </div>
        )}
      </div>
    </section>
  );
}

const words = { ALLOW: { text: "Allowed", tone: "ok" }, REQUIRE_APPROVAL: { text: "Asks a person", tone: "wait" }, DENY: { text: "Denied", tone: "no" } } as const;

function Verdict({ when, result, none }: { when: string; result: Simulation | null; none: string }) {
  if (!result) return <Note>{`${when}: ${none}`}</Note>;
  const { text, tone } = words[result.decision];
  return (
    <div className="flex gap-4 rounded-[20px] bg-card p-5 shadow-card ring-1 ring-border">
      <Outcome tone={tone} className="size-12 rounded-2xl" />
      <div className="flex min-w-0 flex-col gap-1.5 text-[14.5px] break-words">
        <h3 className="text-xl leading-tight font-semibold tracking-[-0.02em]">
          <span className="mb-1 block text-sm font-normal tracking-normal text-muted-foreground">{when}</span> {text}
        </h3>
        {result.mode === "SHADOW" && result.decision !== "ALLOW" && <p>The agent is in shadow mode, so the call would still go through.</p>}
        {result.violations?.map((v) => <p key={`${v.rule_id} ${v.message}`}>{v.message}</p>)}
        {result.rule_ids && result.rule_ids.length > 0 && <p className="font-mono text-[13px] text-muted-foreground">{result.rule_ids.join(", ")}</p>}
      </div>
    </div>
  );
}
