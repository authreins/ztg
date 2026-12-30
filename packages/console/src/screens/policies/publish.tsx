"use client";

import { Button } from "../../components/button";
import { Dialog } from "../../components/dialog";
import { Icon } from "../../components/icon";
import { Refresh } from "../../components/refresh";
import { Time } from "../../components/time";
import { parts, Surface } from "../../components/surface";
import { Card, Note, Pill, Problem } from "../../components/ui";
import { keyPlace } from "../../lib/vaults";
import type { Policy } from "../../lib/types";
import { useSend } from "../../lib/use-send";

type Change = { title: string; plus: string[]; minus: string[] };

const compare = (title: string, before: string[], after: string[]): Change => ({ title, plus: after.filter((l) => !before.includes(l)), minus: before.filter((l) => !after.includes(l)) });

/** What publishing would change, for each connector and each agent that is published already. */
function changes(policy: Policy): Change[] {
  const agents = policy.agents.filter((a) => a.published || !a.draft).map(({ slug, published, draft }) => {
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
  if (!policy.changed && !policy.problem && policy.active) {
    return (
      <section className="flex flex-wrap items-center gap-4 rounded-[20px] border border-border bg-card p-4 shadow-xs sm:px-5">
        <span className="grid size-11 place-items-center rounded-[14px] bg-ok-soft text-ok">
          <Icon name="shield" className="size-6" />
        </span>
        <p className="min-w-0 flex-1 basis-52">
          <span className="block font-semibold">Everything is published</span>
          <span className="block text-[14.5px] text-muted-foreground">
            Since <Time at={policy.active.published_at} />, by {policy.active.published_by}
          </span>
        </p>
        {status}
      </section>
    );
  }
  const list = changes(policy);
  const fresh = policy.agents.flatMap(({ slug, published, draft }) => (draft && !published ? [{ slug, draft }] : []));
  return (
    <Card
      title={policy.active ? "Not published yet" : "Your first policy"}
      hint={policy.active ? "This is what would change. Agents don’t see it until you publish." : "This is what your agents could do. Nothing is in effect until you publish."}
      className="border-primary/30"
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
      {fresh.map(({ slug, draft }) => (
        <div key={slug} className="rounded-[20px] bg-canvas p-5">
          <h3 className="mb-5 flex items-center gap-2.5 font-semibold">
            <Icon name="agents" className="size-5 text-muted-foreground" />
            New agent {slug}
          </h3>
          {draft.mode === "SHADOW" && (
            <Note tone="wait" className="mb-5">
              Shadow mode: these rules are only recorded. Every call goes through.
            </Note>
          )}
          <Surface summary={draft} />
        </div>
      ))}
      {list.map(({ title, plus, minus }) => (
        <details key={title} open={minus.length > 0 || plus.length < 6} className="rounded-[20px] bg-canvas px-5 py-4">
          <summary className="cursor-pointer font-semibold">
            {title}
            <span className="ml-3 text-sm font-normal text-muted-foreground">
              {plus.length > 0 && `${plus.length} added`}
              {plus.length > 0 && minus.length > 0 && ", "}
              {minus.length > 0 && `${minus.length} removed`}
            </span>
          </summary>
          <ul className="mt-3.5 max-h-96 overflow-y-auto rounded-2xl border border-border bg-card py-2 font-mono text-[13px] leading-relaxed">
            {minus.map((line) => (
              <li key={line} className="bg-destructive-soft px-4.5 py-1 break-words text-destructive">
                <span className="sr-only">Removed: </span>- {line}
              </li>
            ))}
            {plus.map((line) => (
              <li key={line} className="bg-ok-soft px-4.5 py-1 break-words text-ok">
                <span className="sr-only">Added: </span>+ {line}
              </li>
            ))}
          </ul>
        </details>
      ))}
      {policy.draft_sha256 && list.length + fresh.length === 0 && <p className="text-muted-foreground">Only details changed that don’t show up in the summary, such as the reasons that agents get.</p>}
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
