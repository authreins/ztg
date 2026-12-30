"use client";

import { useState } from "react";
import { Button } from "../../../components/button";
import { Copy } from "../../../components/copy";
import { Dialog } from "../../../components/dialog";
import { Field, Select } from "../../../components/field";
import { Icon } from "../../../components/icon";
import { Refresh } from "../../../components/refresh";
import { Time, useSecondsLeft } from "../../../components/time";
import { Card, Note, Pill, Problem, Rows, Window } from "../../../components/ui";
import type { AgentDetail, Token, Trigger } from "../../../lib/types";
import { useSend } from "../../../lib/use-send";

const triggers: Record<Trigger, string> = { interactive: "A person at a keyboard", cron: "A schedule", webhook: "Another system" };

export function Tokens({ agent, tokens, admin, approver }: { agent: AgentDetail; tokens: Token[]; admin: boolean; approver: boolean }) {
  const { run, busy, error } = useSend();
  const [fresh, setFresh] = useState("");
  const command = `claude mcp add --transport http ztg \\\n  ${agent.mcp_url} \\\n  --header "Authorization: Bearer ${fresh}"`;
  return (
    <>
      <section className="flex flex-col gap-5 rounded-[20px] border border-border bg-card p-5 shadow-xs sm:p-7">
        <div>
          <h2 className="text-xl font-semibold tracking-[-0.02em]">{fresh ? "Your token is ready" : "Give it a token"}</h2>
          <p className="mt-1 max-w-[640px] text-muted-foreground">The agent uses its token at this address. It never sees the keys of your connectors.</p>
          <p className="mt-3 inline-flex max-w-full items-center gap-2.5 rounded-xl border border-border bg-canvas px-3.5 py-2 font-mono text-[13px] break-all">
            <Icon name="send" className="size-4 text-primary" />
            <span className="min-w-0">{agent.mcp_url}</span>
          </p>
        </div>
      {admin &&
        (fresh ? (
          <div className="flex flex-col gap-3">
            <Note tone="wait">Copy this now. ZTG does not keep the token and can’t show it again.</Note>
            <p className="font-medium">For Claude Code, run this in your terminal:</p>
            <Window title="Terminal">
              <pre className="px-4 py-3.5 font-mono text-[13px] leading-relaxed break-words whitespace-pre-wrap">{command}</pre>
            </Window>
            <div className="flex flex-wrap gap-2.5">
              <Copy text={command} label="Copy the command" look="primary" />
              <Copy text={fresh} label="Copy only the token" />
              <Button onClick={() => setFresh("")}>Done</Button>
            </div>
          </div>
        ) : (
          <form
            method="post"
            className="grid items-end gap-3 md:grid-cols-[1fr_1fr_auto]"
            onSubmit={async (event) => {
              event.preventDefault();
              const form = new FormData(event.currentTarget);
              const result = await run<{ token: string }>("POST", `agents/${agent.slug}/tokens`, { name: form.get("token_name"), trigger: form.get("trigger"), ttl_seconds: agent.max_token_ttl_seconds });
              if (result.ok) setFresh(result.data.token);
            }}
          >
            <Field name="token_name" label="Where will the token be used?" placeholder="Ann’s laptop" maxLength={100} autoComplete="off" />
            <Select name="trigger" label="What starts the agent there?" defaultValue={agent.caller_mode === "autonomous" ? "cron" : "interactive"}>
              {Object.entries(triggers).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </Select>
            <Button type="submit" look="primary" className="min-h-11.5" disabled={busy}>
              <Icon name="key" className="size-4.5" />
              Make a token
            </Button>
          </form>
        ))}
        <Problem error={error} />
      </section>
      {tokens.length > 0 && (
        <Card title="Tokens">
          <Rows>
            {tokens.map((t) => (
              <TokenRow key={t.id} token={t} agent={agent.slug} approver={approver} />
            ))}
          </Rows>
        </Card>
      )}
    </>
  );
}

function TokenRow({ token, agent, approver }: { token: Token; agent: string; approver: boolean }) {
  const { run, busy, error } = useSend();
  const over = useSecondsLeft(token.expires_at) === 0;
  return (
    <li className="flex flex-wrap items-center gap-x-4 gap-y-2.5">
      <span className={`grid size-9 place-items-center rounded-xl ${token.revoked || over ? "bg-muted text-faint" : "bg-ring-soft text-primary"}`}>
        <Icon name="key" className="size-4.5" />
      </span>
      <div className="min-w-0 flex-1 basis-52">
        <p className="font-medium break-words">{token.name || "No name"}</p>
        <p className="text-[13px] text-muted-foreground">
          {triggers[token.trigger]}. Made by {token.created_by}. {over ? "Ended" : "Until"} <Time at={token.expires_at} />
        </p>
        <Problem error={error} before="The token still works." />
      </div>
      {token.revoked ? (
        <Pill tone="no">Revoked</Pill>
      ) : over ? (
        <Pill>Ended</Pill>
      ) : (
        approver && (
          <Dialog open="Revoke" title={`Revoke the token “${token.name || "No name"}”?`} look="danger" disabled={busy}>
            {(close) => (
              <>
                <p className="text-muted-foreground">Whatever uses it can no longer call any tool. This can’t be undone, but you can make a new token.</p>
                <div className="flex justify-end gap-2.5">
                  <Button onClick={close}>Cancel</Button>
                  <Button
                    look="danger"
                    disabled={busy}
                    onClick={async () => {
                      await run("POST", `agents/${agent}/tokens/${token.id}/revoke`, {});
                      close();
                    }}
                  >
                    {busy ? "Revoking…" : "Revoke"}
                  </Button>
                </div>
              </>
            )}
          </Dialog>
        )
      )}
    </li>
  );
}

export function ClearTaint({ agent, tainted, admin }: { agent: string; tainted: boolean | null; admin: boolean }) {
  const { run, busy, error } = useSend();
  if (tainted === null) {
    return (
      <Note tone="wait">
        <Refresh />
        ZTG can’t tell right now whether this agent read untrusted content, so its stricter rules apply.
      </Note>
    );
  }
  return (
    <Note
      tone="wait"
      action={
        admin && (
          <Button disabled={busy} onClick={() => run("POST", `agents/${agent}/clear-taint`, {})}>
            Clear the taint
          </Button>
        )
      }
    >
      This agent just read something that a stranger could have written, so its stricter rules apply for up to 30 minutes.
      <Problem error={error} />
    </Note>
  );
}
