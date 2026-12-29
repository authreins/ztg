"use client";

import { useState } from "react";
import { Button } from "@/components/button";
import { send, type ApiError } from "@/lib/api";

type Answer = { ok: boolean; verified: number; hash: string; problem?: string };

export function Verify() {
  const [busy, setBusy] = useState(false);
  const [answer, setAnswer] = useState<Answer | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const rows = answer && `${answer.verified.toLocaleString("en-US")} ${answer.verified === 1 ? "row" : "rows"}`;
  return (
    <section className="flex flex-wrap items-center justify-between gap-x-7 gap-y-5 rounded-[24px] bg-deep px-5 py-7 text-deep-foreground sm:px-8">
      <Chain colour={error || !answer ? "stroke-white/40" : answer.ok ? "stroke-[#34d399]" : "stroke-denied"} />
      <div role="status" className="min-w-0 flex-1 basis-80">
        <h2 className="text-2xl leading-tight font-semibold tracking-[-0.03em]">{error ? "The check did not run" : !answer ? "Is the log intact?" : answer.ok ? "The log is intact" : "The log was changed"}</h2>
        <p className="mt-1.5 max-w-[600px] break-words text-white/80">
          {error
            ? error.message
            : !answer
              ? "Every row is signed and carries the hash of the row before it. The check reads all of them."
              : answer.ok
                ? `${rows} checked. The check can’t tell if somebody cut off the newest rows, unless you keep a copy of the last hash somewhere else.`
                : `Only the first ${rows} are in order. ${answer.problem}`}
        </p>
        {answer && <p className="mt-2 font-mono text-[13px] break-all text-white/70">Last hash: {answer.hash}</p>}
      </div>
      <Button
        className="min-h-12 border-card bg-card px-5 text-foreground"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          const result = await send<Answer>("GET", "audit/verify");
          setBusy(false);
          setAnswer(result.ok ? result.data : null);
          setError(result.ok ? null : result.error);
        }}
      >
        {busy ? "Checking…" : answer || error ? "Check again" : "Check the log"}
      </Button>
    </section>
  );
}

/** Rows that hold on to each other. */
function Chain({ colour }: { colour: string }) {
  return (
    <svg aria-hidden="true" viewBox="0 0 132 44" fill="none" strokeWidth="2.5" strokeLinecap="round" className={`w-33 shrink-0 transition-colors max-md:hidden ${colour}`}>
      {[2, 48, 94].map((x) => (
        <rect key={x} x={x} y="4" width="36" height="36" rx="11" />
      ))}
      <path d="M28 22h30M74 22h30" />
    </svg>
  );
}
