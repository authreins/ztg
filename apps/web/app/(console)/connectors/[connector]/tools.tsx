"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "@/components/button";
import { Dialog } from "@/components/dialog";
import { Card, Code, Pill, Problem } from "@/components/ui";
import { send, type ApiError } from "@/lib/api";
import type { Tone } from "@/lib/calls";
import type { ConnectorDetail, Definition, Tool, ToolState } from "@/lib/types";
import { useSend } from "@/lib/use-send";

const states: Record<ToolState, { label: string; tone: Tone }> = {
  quarantined: { label: "New, hidden", tone: "wait" },
  changed: { label: "Changed, hidden", tone: "wait" },
  approved: { label: "Approved", tone: "ok" },
  missing: { label: "Gone from the server", tone: "plain" },
};

export function Tools({ connector, admin }: { connector: ConnectorDetail; admin: boolean }) {
  const { run, busy, error } = useSend();
  // The hash goes with the name, so that a tool that changes meanwhile is no longer picked.
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set());
  const tools = connector.tool_list;
  const open = tools.filter((t) => t.offered && (t.state === "quarantined" || t.state === "changed"));
  const key = (t: Tool) => `${t.name} ${t.offered?.sha256}`;
  const chosen = open.filter((t) => picked.has(key(t)));
  const path = `connectors/${connector.slug}`;
  const toggle = (t: Tool) => {
    const next = new Set(picked);
    if (!next.delete(key(t))) next.add(key(t));
    setPicked(next);
  };

  return (
    <Card
      title="Tools"
      action={
        admin && (
          <div className="flex flex-wrap gap-2.5">
            <Button disabled={busy} onClick={() => run("POST", `${path}/refresh`, {})}>
              Read the tools again
            </Button>
            {open.length > 0 && (
              <Button look="primary" disabled={busy || chosen.length === 0} onClick={() => run("POST", `${path}/tools`, { approve: chosen.map((t) => ({ name: t.name, sha256: t.offered?.sha256 })), quarantine: [] })}>
                Approve {chosen.length || ""} selected
              </Button>
            )}
          </div>
        )
      }
    >
      <p className="text-muted-foreground">Agents can’t see or call a tool until you approve it. Approving it doesn’t give anyone access: a pack still has to allow it.</p>
      <Problem error={error} />
      {admin && open.length > 0 && (
        <label className="flex items-center gap-3 px-1 text-sm font-medium">
          <input type="checkbox" className="size-4.5 accent-foreground" checked={chosen.length === open.length} onChange={() => setPicked(new Set(chosen.length === open.length ? [] : open.map(key)))} />
          Select all {open.length}
        </label>
      )}
      {tools.length === 0 && <p>No tools were read yet.</p>}
      <ul className="-mx-4.5 sm:-mx-6">
        {tools.map((t) => (
          <li key={t.name} className="flex gap-3 border-t border-border px-5.5 py-3.5 sm:px-7">
            {admin && open.length > 0 && (
              <input type="checkbox" aria-label={`Select ${t.name}`} className="mt-1 size-4.5 shrink-0 accent-foreground disabled:invisible" disabled={!open.includes(t)} checked={chosen.includes(t)} onChange={() => toggle(t)} />
            )}
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <span className="font-mono text-[14px] font-medium break-all">{t.name}</span>
                <Pill tone={states[t.state].tone}>{states[t.state].label}</Pill>
                <span className="text-[13px] text-muted-foreground">
                  {t.known ? (t.action_class === "read" ? "Reads" : "Makes changes") : "Unknown to the profile, so it counts as a change"}
                  {t.untrusted && ". What it reads may come from strangers"}
                </span>
              </div>
              <p className="mt-1 line-clamp-3 text-sm break-words text-muted-foreground">{(t.offered ?? t.approved)?.definition.description}</p>
              <details className="mt-1.5 text-sm">
                <summary className="cursor-pointer text-muted-foreground">{t.state === "changed" ? "Compare with what was approved" : "Everything the agent sees"}</summary>
                {t.state === "changed" && t.approved && <Shown title="Approved" definition={t.approved} />}
                {t.offered && <Shown title={t.state === "changed" ? "New" : ""} definition={t.offered} />}
              </details>
              {admin && t.approved && (
                <button type="button" disabled={busy} onClick={() => run("POST", `${path}/tools`, { approve: [], quarantine: [t.name] })} className="mt-1.5 text-sm text-destructive underline underline-offset-3 disabled:opacity-45">
                  Hide {t.name} again
                </button>
              )}
            </div>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function Shown({ title, definition }: { title: string; definition: Definition }) {
  return (
    <div className="mt-2.5">
      {title && <p className="mb-1.5 font-medium">{title}</p>}
      <Code className="max-h-96 overflow-y-auto">{JSON.stringify(definition.definition, null, 2)}</Code>
    </div>
  );
}

export function DeleteConnector({ name }: { name: string }) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  return (
    <Dialog open="Delete the connector" title={`Delete ${name}?`} look="danger">
      {(close) => (
        <>
          <p className="text-muted-foreground">Its approved tools are forgotten. Agents lose it when you publish the policy next.</p>
          <Problem error={error} />
          <div className="flex justify-end gap-2.5">
            <Button onClick={close}>Cancel</Button>
            <Button
              look="danger"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                const result = await send("DELETE", `connectors/${name}`);
                setBusy(false);
                if (!result.ok) return setError(result.error);
                router.push("/connectors");
                router.refresh();
              }}
            >
              Delete
            </Button>
          </div>
        </>
      )}
    </Dialog>
  );
}
