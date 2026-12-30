"use client";

import { createContext, use, useState } from "react";
import { Button } from "../../components/button";
import { Dialog } from "../../components/dialog";
import { Icon } from "../../components/icon";
import { Countdown, useSecondsLeft } from "../../components/time";
import { Note, Problem } from "../../components/ui";
import type { ApiError, Result } from "../../lib/api";
import type { Tone } from "../../lib/calls";
import { useSend } from "../../lib/use-send";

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
  const answer = async (path: string, body: unknown, done: string, tone: Tone = "ok", announceError = true): Promise<Result<null>> => {
    const result: Result<null> = await run("POST", path, body);
    if (result.ok) say(`${title}: ${done}`, tone);
    else if (announceError) say(`${title}: your answer was not saved. ${result.error.message}`, "no");
    return result;
  };
  return { answer, busy };
}

export function Decide({ id, asked, expires, title, mayDecide }: { id: string; asked: string; expires: string; title: string; mayDecide: boolean }) {
  const { answer, busy } = useAnswer(title);
  const left = useSecondsLeft(expires);
  if (left === 0) return <Note>Time is up, so the call is denied.</Note>;
  return (
    <div className="flex flex-wrap items-center gap-x-5 gap-y-4">
      {mayDecide && (
        <div className="flex flex-1 basis-64 gap-2.5">
          <Button look="primary" className="min-h-12.5 flex-1 text-base" disabled={busy} aria-label={`Approve ${title}`} onClick={() => answer(`approvals/${id}/decide`, { approve: true }, "approved. The agent can now make this call once.")}>
            <Icon name="check" className="size-4.5" />
            Approve
          </Button>
          <Button look="danger" className="min-h-12.5 flex-1 text-base" disabled={busy} aria-label={`Deny ${title}`} onClick={() => answer(`approvals/${id}/decide`, { approve: false }, "denied.", "plain")}>
            <Icon name="cross" className="size-4.5" />
            Deny
          </Button>
        </div>
      )}
      {busy ? <p className="text-sm text-muted-foreground">Waiting for ztg-control to confirm…</p> : left !== null && <Clock left={left} total={(Date.parse(expires) - Date.parse(asked)) / 1000} />}
    </div>
  );
}

function Clock({ left, total }: { left: number; total: number }) {
  return (
    <p className="flex items-center gap-2.5 text-sm text-muted-foreground">
      <svg viewBox="0 0 36 36" fill="none" strokeWidth="4" strokeLinecap="round" aria-hidden="true" className="size-9 -rotate-90">
        <circle cx="18" cy="18" r="15" className="stroke-muted" />
        <circle cx="18" cy="18" r="15" pathLength="100" strokeDasharray={`${Math.min(100, (left / total) * 100)} 100`} className={left < 60 ? "stroke-no-mark" : "stroke-primary"} />
      </svg>
      <span>
        <span className="block text-base font-medium text-foreground">
          <Countdown seconds={left} />
          <span className="sr-only">{Math.ceil(left / 60)} minutes</span>
        </span>{" "}
        left to answer
      </span>
    </p>
  );
}

export function Settle({ id, title }: { id: string; title: string }) {
  const { answer, busy } = useAnswer(title);
  const [dialogError, setDialogError] = useState<ApiError | null>(null);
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
            <Problem error={dialogError} before="Your answer was not saved." />
            <div className="flex justify-end gap-2.5">
              <Button
                disabled={busy}
                onClick={() => {
                  setDialogError(null);
                  close();
                }}
              >
                Cancel
              </Button>
              <Button
                look="primary"
                disabled={busy}
                onClick={async () => {
                  setDialogError(null);
                  const result = await answer(path, { happened: false }, "settled as never happened. The agent may try again.", "ok", false);
                  if (!result.ok) setDialogError(result.error);
                  else close();
                }}
              >
                {busy ? "Saving…" : "It never happened"}
              </Button>
            </div>
          </>
        )}
      </Dialog>
    </div>
  );
}
