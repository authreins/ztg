"use client";

import { useRouter } from "next/navigation";
import { useState, type SubmitEvent } from "react";
import { Button } from "../../components/button";
import { Choices, Field, Part, Pick, Select } from "../../components/field";
import { Note, Problem } from "../../components/ui";
import { send, type ApiError } from "../../lib/api";
import type { Agent, CallerMode, Mode } from "../../lib/types";
import { callers } from "./callers";

const day = 86_400;
const lifetimes = [1, 7, 30, 90];

/** Makes an agent, or changes the one that it gets. starters are the starter packs that nobody has copied yet. */
export function AgentForm({ agent, packs, starters }: { agent?: Agent; packs: string[]; starters: string[] }) {
  const router = useRouter();
  const [name, setName] = useState(agent?.name ?? "");
  const [slug, setSlug] = useState<string | null>(null);
  const [caller, setCaller] = useState<CallerMode>(agent?.caller_mode ?? "single_owner");
  const [mode, setMode] = useState<Mode>(agent?.mode ?? "ENFORCE");
  const [chosen, setChosen] = useState<string[]>(agent?.packs ?? (packs.length + starters.length === 1 ? [...packs, ...starters] : []));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [saved, setSaved] = useState(false);

  const suggested = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 63);
  const ttl = agent?.max_token_ttl_seconds ?? 30 * day;

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setBusy(true);
    setError(null);
    setSaved(false);
    const save = async () => {
      for (const template of chosen.filter((p) => !packs.includes(p))) {
        const copied = await send("POST", "packs", { template });
        if (!copied.ok && copied.error.code !== "PACK_EXISTS") return copied;
      }
      const fields = { name, caller_mode: caller, mode, max_token_ttl_seconds: Number(form.get("ttl")), packs: chosen, overrides_yaml: agent?.overrides_yaml ?? "" };
      return agent ? send<Agent>("PUT", `agents/${agent.slug}`, fields) : send<Agent>("POST", "agents", { slug: slug ?? suggested, ...fields });
    };
    const result = await save();
    setBusy(false);
    if (!result.ok) {
      setError(result.error);
      return;
    }
    if (!agent && result.data) router.push(`/agents/${result.data.slug}`);
    else setSaved(true);
    router.refresh();
  }

  return (
    <form method="post" onSubmit={submit} className="flex max-w-[860px] flex-col gap-9">
      <Part title="Identity" text="How you recognise it here and in the log.">
        <Field name="name" label="Name" placeholder="Claude Code" value={name} maxLength={100} onChange={(event) => setName(event.target.value)} autoComplete="off" />
        {!agent && (
          <Field name="slug" label="Short name" hint="Part of the agent’s address, so it can’t change later." value={slug ?? suggested} onChange={(event) => setSlug(event.target.value)} pattern="[a-z0-9]([a-z0-9\-]*[a-z0-9])?" maxLength={63} autoComplete="off" autoCapitalize="none" className="font-mono" />
        )}
      </Part>
      <Part title="Caller" text="Rules can treat a person and a script differently.">
        <Choices legend="Who does it act for?">
          {(Object.keys(callers) as CallerMode[]).map((c) => (
            <Pick key={c} name="caller" label={callers[c].label} hint={callers[c].hint} checked={caller === c} onChange={() => setCaller(c)} />
          ))}
        </Choices>
      </Part>
      <Part title="Rules" text="A pack is a set of rules for one connector.">
        <Choices legend="What may it do?">
          {[...packs, ...starters].map((p) => (
            <Pick
              key={p}
              type="checkbox"
              label={p}
              hint={packs.includes(p) ? undefined : "Starter pack. You can read and change its rules under Policies"}
              checked={chosen.includes(p)}
              onChange={() => setChosen(chosen.includes(p) ? chosen.filter((c) => c !== p) : [...chosen, p])}
            />
          ))}
          {chosen.length === 0 && <p className="text-[13px] text-muted-foreground">Without a pack, every call is denied.</p>}
        </Choices>
        <Choices legend="What happens to calls that the rules deny?">
          <Pick name="mode" label="They are refused" checked={mode === "ENFORCE"} onChange={() => setMode("ENFORCE")} />
          <Pick name="mode" label="They go through and are only recorded" hint="Shadow mode, to see what new rules would do" checked={mode === "SHADOW"} onChange={() => setMode("SHADOW")} />
          {mode === "SHADOW" && <Note tone="wait">Nothing is blocked in this mode: no limit, no approval and no rule stops a call.</Note>}
        </Choices>
      </Part>
      <Part title="Tokens" text="After this time the agent needs a new one.">
        <Select name="ttl" label="Its tokens last at most" defaultValue={ttl}>
          {!lifetimes.includes(ttl / day) && <option value={ttl}>{Math.round(ttl / 60)} minutes</option>}
          {lifetimes.map((d) => (
            <option key={d} value={d * day}>
              {d === 1 ? "1 day" : `${d} days`}
            </option>
          ))}
        </Select>
      </Part>
      <Problem error={error} />
      <div role="status" className="empty:hidden">
        {saved && <Note tone="ok">Saved. It takes effect when you publish the policy.</Note>}
      </div>
      <div className="flex justify-end border-t border-border pt-6">
        <Button type="submit" look="primary" disabled={busy}>
          {agent ? "Save" : "Make the agent"}
        </Button>
      </div>
    </form>
  );
}
