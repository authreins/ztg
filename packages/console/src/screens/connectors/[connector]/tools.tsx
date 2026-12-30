"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "../../../components/button";
import { Dialog } from "../../../components/dialog";
import { Card, Code, Empty, Pill, Problem, Rows } from "../../../components/ui";
import { send, type ApiError } from "../../../lib/api";
import type { Tone } from "../../../lib/calls";
import type { ConnectorDetail, Definition, Tool, ToolState } from "../../../lib/types";
import { useSend } from "../../../lib/use-send";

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

  const groups = [
    { title: "To review", hint: "New, or changed since somebody approved them. Agents can’t see them.", tools: open },
    { title: "Read", hint: "They only look things up.", tools: tools.filter((t) => t.state === "approved" && t.action_class === "read") },
    { title: "Make changes", hint: "They can move money or change data.", tools: tools.filter((t) => t.state === "approved" && t.action_class !== "read") },
    { title: "Gone", hint: "The server no longer offers them.", tools: tools.filter((t) => !open.includes(t) && t.state !== "approved") },
  ].filter((g) => g.tools.length > 0);

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <p className="max-w-[640px] text-muted-foreground">Agents can’t see or call a tool until you approve it. Approving it doesn’t give anyone access: a pack still has to allow it.</p>
        {admin && (
          <Button disabled={busy} onClick={() => run("POST", `${path}/refresh`, {})}>
            Read the tools again
          </Button>
        )}
      </div>
      <Problem error={error} />
      {tools.length === 0 && (
        <Empty icon="connectors" title="No tools were read yet">
          Check the address and the key under Settings, then read the tools again.
        </Empty>
      )}
      {groups.map((group) => (
        <Card key={group.title} title={`${group.title} (${group.tools.length})`} hint={group.hint}>
          {admin && group.tools === open && (
            // Stays in view while you look through a long list.
            <div className="sticky top-2 z-10 flex flex-wrap items-center justify-between gap-3 rounded-2xl bg-ring-soft py-2 pr-2 pl-4">
              <label className="flex min-h-10 cursor-pointer items-center gap-3 font-medium">
                <input type="checkbox" className="size-4.5 accent-primary" checked={chosen.length === open.length} onChange={() => setPicked(new Set(chosen.length === open.length ? [] : open.map(key)))} />
                Select all {open.length}
              </label>
              <Button look="primary" disabled={busy || chosen.length === 0} onClick={() => run("POST", `${path}/tools`, { approve: chosen.map((t) => ({ name: t.name, sha256: t.offered?.sha256 })), quarantine: [] })}>
                Approve {chosen.length || ""} selected
              </Button>
            </div>
          )}
          <Rows>
            {group.tools.map((t) => (
              <li key={t.name} className="flex gap-3.5">
                {admin && group.tools === open && <input type="checkbox" aria-label={`Select ${t.name}`} className="mt-1 size-4.5 shrink-0 accent-primary" checked={chosen.includes(t)} onChange={() => toggle(t)} />}
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                    <span className="font-mono text-[14px] font-medium break-all">{t.name}</span>
                    <Pill tone={states[t.state].tone}>{states[t.state].label}</Pill>
                    {t.untrusted && <Pill>Reads what strangers wrote</Pill>}
                    {!t.known && <Pill>Unknown to the profile</Pill>}
                    {group.tools === open && t.known && <Pill>{t.action_class === "read" ? "Reads" : "Makes changes"}</Pill>}
                  </div>
                  <p className="mt-1 line-clamp-2 max-w-[820px] text-[14.5px] break-words text-muted-foreground">{(t.offered ?? t.approved)?.definition.description}</p>
                  <div className="mt-1.5 flex flex-wrap items-start gap-x-5 gap-y-1 text-sm">
                    <details className="min-w-0 open:basis-full">
                      <summary className="cursor-pointer text-muted-foreground hover:text-foreground">{t.state === "changed" ? "Compare with what was approved" : "Everything the agent sees"}</summary>
                      {t.state === "changed" && t.approved && <Shown title="Approved" definition={t.approved} />}
                      {t.offered && <Shown title={t.state === "changed" ? "New" : ""} definition={t.offered} />}
                    </details>
                    {admin && t.approved && (
                      <button type="button" aria-label={`Hide ${t.name} again`} disabled={busy} onClick={() => run("POST", `${path}/tools`, { approve: [], quarantine: [t.name] })} className="text-muted-foreground hover:text-destructive disabled:opacity-45">
                        Hide it again
                      </button>
                    )}
                  </div>
                </div>
              </li>
            ))}
          </Rows>
        </Card>
      ))}
    </>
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
