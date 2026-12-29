"use client";

import { Button } from "@/components/button";
import { Dialog } from "@/components/dialog";
import { Field } from "@/components/field";
import { Problem } from "@/components/ui";
import { useSend } from "@/lib/use-send";

/** Stops one agent, or without one all of them. */
export function Stop({ agent, name, className }: { agent?: string; name?: string; className?: string }) {
  const { run, busy, error } = useSend();
  return (
    <Dialog icon="stop" className={className} open={agent ? "Stop this agent" : "Stop all agents"} title={agent ? `Stop ${name}?` : "Stop all agents?"} look="danger" disabled={busy}>
      {(close) => (
        <form
          className="flex flex-col gap-4.5"
          onSubmit={async (event) => {
            event.preventDefault();
            const reason = String(new FormData(event.currentTarget).get("reason"));
            const result = await run("POST", "kill-switches", { scope: agent ? "agent" : "tenant", agent: agent ?? "", on: true, reason });
            if (result.ok) close();
          }}
        >
          <p className="text-muted-foreground">Every new call is refused, and calls that wait for an approval are dropped. A call that was sent already can’t be taken back. Only an admin can start {agent ? "it" : "them"} again.</p>
          <Field name="reason" label="Reason (optional)" required={false} maxLength={500} autoComplete="off" />
          <Problem error={error} before={agent ? "The agent still runs." : "The agents still run."} />
          <div className="flex justify-end gap-2.5">
            <Button onClick={close}>Cancel</Button>
            <Button type="submit" look="danger" disabled={busy}>
              {busy ? "Stopping…" : agent ? "Stop it" : "Stop all agents"}
            </Button>
          </div>
        </form>
      )}
    </Dialog>
  );
}

export function Start({ agent }: { agent?: string }) {
  const { run, busy, error } = useSend();
  return (
    <>
      <Button className="text-foreground" disabled={busy} onClick={() => run("POST", "kill-switches", { scope: agent ? "agent" : "tenant", agent: agent ?? "", on: false, reason: "" })}>
        {busy ? "Starting…" : agent ? "Let it run again" : "Let agents run again"}
      </Button>
      <Problem error={error} />
    </>
  );
}
