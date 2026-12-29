"use client";

import { Button } from "@/components/button";
import { Dialog } from "@/components/dialog";
import { Refresh } from "@/components/refresh";
import { parts } from "@/components/surface";
import { Card, Note, Pill, Problem } from "@/components/ui";
import { keyPlace } from "@/lib/connectors";
import type { Policy } from "@/lib/types";
import { useSend } from "@/lib/use-send";

type Change = { title: string; plus: string[]; minus: string[] };

const compare = (title: string, before: string[], after: string[]): Change => ({ title, plus: after.filter((l) => !before.includes(l)), minus: before.filter((l) => !after.includes(l)) });

/** What publishing would change, for each agent and connector. */
function changes(policy: Policy): Change[] {
  const agents = policy.agents.map(({ slug, published, draft }) => {
    const lines = (s: typeof draft) => (s ? [s.mode === "SHADOW" ? "Shadow mode: rules are only recorded" : "Rules are enforced", ...parts.flatMap(({ key, title }) => (s[key] ?? []).map((line) => `${title}: ${line}`))] : []);
    return compare(`Agent ${slug}`, lines(published), lines(draft));
  });
  const connectors = policy.connectors.map(({ slug, published, draft }) => {
    const lines = (c: typeof draft) =>
      c ? [`Address: ${c.base_url}`, `Key: ${keyPlace(c.secret)}`, `Connector Profile: ${c.profile_yaml ? `${profileName(c.profile_yaml)}, ${c.profile_yaml.length} characters` : "none"}`, ...(c.tools ?? []).map((t) => `Tool: ${t.name}, ${t.sha256.slice(0, 8)}`)] : [];
    return compare(`Connector ${slug}`, lines(published), lines(draft));
  });
  return [...agents, ...connectors].filter((c) => c.plus.length + c.minus.length > 0);
}

const profileName = (yaml: string) => /^name: *(\S+)/m.exec(yaml)?.[1] ?? "unnamed";

export function Publish({ policy, admin }: { policy: Policy; admin: boolean }) {
  const { run, busy, error } = useSend();
  const status =
    policy.active &&
    (policy.delivered ? (
      <Pill tone="ok">Version {policy.active.version} is live</Pill>
    ) : (
      <>
        <Refresh />
        <Pill tone="wait">Version {policy.active.version} is on its way to the runtimes</Pill>
      </>
    ));
  if (policy.agents.length === 0) {
    return <Note>Nothing to publish yet: make an agent first.</Note>;
  }
  if (!policy.changed && !policy.problem) return <div>{status}</div>;
  const list = changes(policy);
  return (
    <Card
      title={policy.active ? "Not published yet" : "Your first policy"}
      action={
        <div className="flex flex-wrap items-center gap-3">
          {status}
          {admin && (
            <Button look="primary" disabled={busy || !policy.draft_sha256} onClick={() => run("POST", "policy/publish", { draft_sha256: policy.draft_sha256 })}>
              {busy ? "Publishing…" : "Publish"}
            </Button>
          )}
        </div>
      }
    >
      <Problem error={error} />
      {policy.problem && <Note tone="no">This can’t be published: {policy.problem}</Note>}
      {list.map(({ title, plus, minus }) => (
        <div key={title}>
          <h3 className="mb-2 font-semibold">{title}</h3>
          <ul className="max-h-96 overflow-y-auto rounded-[14px] bg-deep px-4 py-3.5 font-mono text-[13px] leading-relaxed text-deep-foreground">
            {minus.map((line) => (
              <li key={line} className="break-words text-[#fda4af]">
                <span className="sr-only">Removed: </span>- {line}
              </li>
            ))}
            {plus.map((line) => (
              <li key={line} className="break-words text-[#6ee7b7]">
                <span className="sr-only">Added: </span>+ {line}
              </li>
            ))}
          </ul>
        </div>
      ))}
      {policy.draft_sha256 && list.length === 0 && <p className="text-muted-foreground">Only details changed that don’t show up in the summary, such as the reasons that agents get.</p>}
    </Card>
  );
}

export function RollBack({ version }: { version: number }) {
  const { run, busy, error } = useSend();
  return (
    <Dialog open="Roll back" title={`Go back to version ${version}?`} disabled={busy}>
      {(close) => (
        <>
          <p className="text-muted-foreground">Its rules are published again as a new version and take effect at once. Connectors and your draft stay as they are.</p>
          <Problem error={error} />
          <div className="flex justify-end gap-2.5">
            <Button onClick={close}>Cancel</Button>
            <Button look="primary" disabled={busy} onClick={async () => (await run("POST", "policy/rollback", { version })).ok && close()}>
              {busy ? "Publishing…" : "Roll back"}
            </Button>
          </div>
        </>
      )}
    </Dialog>
  );
}

export function CopyStarter({ name }: { name: string }) {
  const { run, busy, error } = useSend();
  return (
    <>
      <Button disabled={busy} onClick={() => run("POST", "packs", { template: name })}>
        Copy it
      </Button>
      <Problem error={error} />
    </>
  );
}
