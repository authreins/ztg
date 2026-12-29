"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/button";
import { CallFacts } from "@/components/call-facts";
import { Time } from "@/components/time";
import { Card, PageHead, Pill } from "@/components/ui";
import { callTitle, outcome, type Tone } from "@/lib/calls";
import type { AuditRow } from "@/lib/types";

const keep = 500;

const filters = [
  { key: "all", label: "All" },
  { key: "ok", label: "Allowed" },
  { key: "wait", label: "Held or unclear" },
  { key: "no", label: "Denied" },
] as const;

/**
 * Follows the audit log, newest first. A browser reconnects by itself only if the stream just
 * ends, not after an error such as 503, so this opens a new stream after every failure. It asks
 * for what came after the last row it has, so no row is lost or shown twice.
 */
function useLive(first: AuditRow[]) {
  const [rows, setRows] = useState(first);
  const [connected, setConnected] = useState(false);
  const last = useRef(first[0]?.seq ?? 0);

  useEffect(() => {
    let source: EventSource;
    let timer: ReturnType<typeof setTimeout>;
    let wait = 1000;
    const open = () => {
      source = new EventSource(`/api/v1/stream/live?after=${last.current}`);
      source.onopen = () => {
        wait = 1000;
        setConnected(true);
      };
      source.onerror = () => {
        source.close();
        setConnected(false);
        timer = setTimeout(open, wait);
        wait = Math.min(wait * 2, 30_000);
      };
      source.addEventListener("audit", (event) => {
        const row = JSON.parse((event as MessageEvent<string>).data) as AuditRow;
        if (row.seq <= last.current) return;
        last.current = row.seq;
        setRows((old) => [row, ...old].slice(0, keep));
      });
    };
    open();
    return () => {
      clearTimeout(timer);
      source.close();
    };
  }, []);
  return { rows, connected };
}

export function Live({ first, children }: { first: AuditRow[]; children: React.ReactNode }) {
  const { rows, connected } = useLive(first);
  const [paused, setPaused] = useState<AuditRow[] | null>(null);
  const [filter, setFilter] = useState<Tone | "all">("all");
  const [picked, setPicked] = useState<number | null>(null);
  const shown = (paused ?? rows).filter((r) => filter === "all" || outcome(r).tone === filter);
  const row = shown.find((r) => r.seq === picked) ?? shown[0];
  const missed = paused ? rows.filter((r) => r.seq > (paused[0]?.seq ?? 0)).length : 0;

  return (
    <>
      <PageHead
        title="Live"
        action={
          <>
            <span role="status" className="self-center">
              {paused ? <Pill>Paused</Pill> : connected ? <Pill tone="ok">Connected</Pill> : <Pill tone="wait">Connecting…</Pill>}
            </span>
            {rows.length > 0 && <Button onClick={() => setPaused(paused ? null : rows)}>{paused ? `Resume${missed ? ` (${missed} new)` : ""}` : "Pause"}</Button>}
          </>
        }
      >
        Every call your agents make, as it happens.
      </PageHead>
      {rows.length === 0 ? (
        children || <p className="text-muted-foreground">No calls yet.</p>
      ) : (
        <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-[minmax(0,1.65fr)_minmax(0,1fr)]">
          <div className="overflow-clip rounded-[22px] border border-border bg-card">
            <div className="border-b border-border px-4 py-3.5">
              <div role="group" aria-label="Show" className="inline-flex max-w-full gap-0.5 overflow-x-auto rounded-full bg-muted p-0.75">
                {filters.map(({ key, label }) => (
                  <button
                    key={key}
                    type="button"
                    aria-pressed={filter === key}
                    onClick={() => setFilter(key)}
                    className="min-h-9.5 shrink-0 rounded-full px-4 text-sm font-medium text-muted-foreground aria-pressed:bg-card aria-pressed:text-foreground aria-pressed:shadow-sm"
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
            {shown.length === 0 && <p className="p-6 text-muted-foreground">No calls like this yet.</p>}
            <ul className="max-h-[70dvh] overflow-y-auto">
              {shown.map((r) => (
                <Row key={r.seq} row={r} current={r === row} pick={() => setPicked(r.seq)} />
              ))}
            </ul>
          </div>
          {row && <Trace row={row} />}
        </div>
      )}
    </>
  );
}

const colours: Record<Tone, string> = { ok: "text-ok", wait: "text-wait", no: "text-destructive", plain: "text-muted-foreground" };

function Row({ row, current, pick }: { row: AuditRow; current: boolean; pick: () => void }) {
  const { label, tone } = outcome(row);
  const { event } = row;
  return (
    <li className="border-t border-border first:border-0">
      <button
        type="button"
        aria-pressed={current}
        onClick={pick}
        className="grid w-full grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3.5 px-4 py-3 text-left leading-snug hover:bg-muted focus-visible:-outline-offset-2 aria-pressed:bg-muted sm:grid-cols-[72px_minmax(0,1fr)_auto] sm:px-6"
      >
        <span className="hidden font-mono text-[13px] text-muted-foreground sm:block">
          <Time at={event.occurred_at} date={false} />
        </span>
        <span className="min-w-0">
          <span className="block font-medium break-words tabular-nums">{callTitle({ ...event, ...amount(row) })}</span>
          <span className="block text-[13px] break-words text-muted-foreground">{row.agent}</span>
        </span>
        <span className={`text-right text-sm font-medium ${colours[tone]}`}>{label}</span>
      </button>
    </li>
  );
}

const amount = ({ event }: AuditRow) => ({ amount_cents: event.reservation?.amount_cents, currency: event.reservation?.currency });

function Trace({ row }: { row: AuditRow }) {
  const { label, tone } = outcome(row);
  const { reservation, approval } = row.event;
  const next = reservation?.state === "IN_DOUBT" ? { href: "/approvals?view=doubt", label: "Settle calls without an answer" } : approval?.state === "PENDING" ? { href: "/approvals", label: "Go to Approvals" } : null;
  return (
    <Card className="lg:sticky lg:top-24">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-[22px] leading-tight font-semibold tracking-[-0.02em] break-words tabular-nums">{callTitle({ ...row.event, ...amount(row) })}</h2>
        <Pill tone={tone}>{label}</Pill>
      </div>
      <CallFacts row={row} />
      {next && (
        <Link href={next.href} className="font-medium underline underline-offset-3">
          {next.label}
        </Link>
      )}
    </Card>
  );
}
