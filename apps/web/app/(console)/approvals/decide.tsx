"use client";

import { createContext, use, useState } from "react";
import { Button } from "@/components/button";
import { Dialog } from "@/components/dialog";
import { Countdown, useSecondsLeft } from "@/components/time";
import { Note } from "@/components/ui";
import type { Result } from "@/lib/api";
import type { Tone } from "@/lib/calls";
import { useSend } from "@/lib/use-send";

const Say = createContext<(text: string, tone: Tone) => void>(() => {});

/** Shows how an answer ended. The card of the call is gone by then. */
export function Answers({ children }: { children: React.ReactNode }) {
  const [said, setSaid] = useState<{ text: string; tone: Tone } | null>(null);
  return (
    <Say value={(text, tone) => setSaid({ text, tone })}>
      <div role="status" className="empty:hidden">
        {said && <Note tone={said.tone}>{said.text}</Note>}
      </div>
      {children}
    </Say>
  );
}

function useAnswer(title: string) {
  const say = use(Say);
  const { run, busy } = useSend();
  const answer = async (path: string, body: unknown, done: string, tone: Tone = "ok") => {
    const result: Result<null> = await run("POST", path, body);
    if (result.ok) say(`${title}: ${done}`, tone);
    else say(`${title}: your answer was not saved. ${result.error.message}`, "no");
  };
  return { answer, busy };
}

export function Decide({ id, expires, title, mayDecide }: { id: string; expires: string; title: string; mayDecide: boolean }) {
  const { answer, busy } = useAnswer(title);
  const left = useSecondsLeft(expires);
  if (left === 0) return <Note>Time is up, so the call is denied.</Note>;
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        {mayDecide && (
          <div className="flex gap-2.5">
            <Button look="primary" disabled={busy} aria-label={`Approve ${title}`} onClick={() => answer(`approvals/${id}/decide`, { approve: true }, "approved. The agent can now make this call once.")}>
              Approve
            </Button>
            <Button look="danger" disabled={busy} aria-label={`Deny ${title}`} onClick={() => answer(`approvals/${id}/decide`, { approve: false }, "denied.", "plain")}>
              Deny
            </Button>
          </div>
        )}
        {left !== null && (
          <p className="text-sm text-muted-foreground">
            <Countdown seconds={left} /> <span className="sr-only">{Math.ceil(left / 60)} minutes</span> left
          </p>
        )}
      </div>
      {busy && <p className="text-sm text-muted-foreground">Waiting for ztg-control to confirm…</p>}
    </>
  );
}

export function Settle({ id, title }: { id: string; title: string }) {
  const { answer, busy } = useAnswer(title);
  const path = `calls-in-doubt/${id}/reconcile`;
  return (
    <div className="flex flex-wrap gap-2.5">
      <Button disabled={busy} aria-label={`${title}: it went through`} onClick={() => answer(path, { happened: true }, "settled as gone through. Its amount stays counted.")}>
        It went through
      </Button>
      <Dialog open="It never happened" title="Did you look it up at the vendor?" disabled={busy}>
        {(close) => (
          <>
            <p className="text-muted-foreground">After this, the amount no longer counts and the agent may make the same call again. If the first one did go through, it would happen twice.</p>
            <div className="flex justify-end gap-2.5">
              <Button onClick={close}>Cancel</Button>
              <Button look="primary" disabled={busy} onClick={() => answer(path, { happened: false }, "settled as never happened. The agent may try again.")}>
                It never happened
              </Button>
            </div>
          </>
        )}
      </Dialog>
    </div>
  );
}
