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
    <section className="flex flex-wrap items-center justify-between gap-5 rounded-[22px] bg-deep px-5 py-6 text-deep-foreground sm:px-7">
      <div role="status" className="min-w-0 flex-1 basis-80">
        <h2 className="text-[22px] leading-tight font-semibold tracking-[-0.02em]">{error ? "The check did not run" : !answer ? "Is the log intact?" : answer.ok ? "The log is intact" : "The log was changed"}</h2>
        <p className="mt-1 break-words text-[#d3d4d9]">
          {error
            ? error.message
            : !answer
              ? "Every row is signed and carries the hash of the row before it. The check reads all of them."
              : answer.ok
                ? `${rows} checked. The check can’t tell if somebody cut off the newest rows, unless you keep a copy of the last hash somewhere else.`
                : `Only the first ${rows} are in order. ${answer.problem}`}
        </p>
        {answer && <p className="mt-2 font-mono text-[13px] break-all text-[#d3d4d9]">Last hash: {answer.hash}</p>}
      </div>
      <Button
        className="border-card bg-card text-foreground"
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
