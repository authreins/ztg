"use client";

import { useEffect, useRef, useState } from "react";
import { Button, LinkButton } from "../../components/button";
import { CallFacts } from "../../components/call-facts";
import { Icon } from "../../components/icon";
import { Time } from "../../components/time";
import { Arguments, Outcome, PageHead, Pill, Way, Window } from "../../components/ui";
import { groupCalls, liveTitle, outcome, parseAuditEvent, type LiveCall, type Tone } from "../../lib/calls";
import type { AuditRow } from "../../lib/types";

const keep = 500;

const filters = [
  { key: "all", label: "All calls", mark: "" },
  { key: "ok", label: "Allowed", mark: "bg-ok-mark" },
  { key: "wait", label: "Held or unclear", mark: "bg-wait-mark" },
  { key: "no", label: "Denied", mark: "bg-no-mark" },
] as const;

const toneOf = (call: LiveCall) => outcome(call.rows[0]).tone;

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
        const row = parseAuditEvent((event as MessageEvent<string>).data);
        if (!row || row.seq <= last.current) return;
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
  const calls = groupCalls(paused ?? rows);
  const shown = calls.filter((c) => filter === "all" || toneOf(c) === filter);
  const call = shown.find((c) => c.key === picked) ?? shown[0];
  const show = (key: number) => {
    setPicked(key);
    // On a phone the details are below the list.
    if (window.matchMedia("(width < 64rem)").matches) requestAnimationFrame(() => document.getElementById("call")?.scrollIntoView({ block: "start" }));
  };
  const missed = paused ? rows.filter((r) => r.seq > (paused[0]?.seq ?? 0)).length : 0;

  return (
    <>
      <PageHead
        title="Live"
        status={<span role="status">{paused ? <Pill>Paused</Pill> : connected ? <Pill tone="ok">Connected</Pill> : <Pill tone="wait">Connecting…</Pill>}</span>}
        action={
          rows.length > 0 && (
            <Button onClick={() => setPaused(paused ? null : rows)}>
              <Icon name={paused ? "play" : "pause"} className="size-4" />
              {paused ? `Resume${missed ? ` (${missed} new)` : ""}` : "Pause"}
            </Button>
          )
        }
      >
        Every call your agents make, as it happens.
      </PageHead>
      {rows.length === 0 ? (
        children || <p className="text-muted-foreground">No calls yet.</p>
      ) : (
        <>
          <section aria-label="Overview" className="rounded-[20px] border border-border bg-card p-5 shadow-xs sm:p-6">
            <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-4">
              <p>
                <span className="block font-mono text-[12.5px] tracking-[0.08em] text-muted-foreground uppercase">{filters.find((f) => f.key === filter)?.label}</span>
                <span className="block text-[36px] leading-tight font-semibold tracking-[-0.04em] tabular-nums">{shown.length}</span>
              </p>
              <div role="group" aria-label="Show" className="grid w-full grid-cols-2 gap-0.5 rounded-xl bg-muted p-1 sm:flex sm:w-auto">
                {filters.map(({ key, label, mark }) => (
                  <button
                    key={key}
                    type="button"
                    aria-pressed={filter === key}
                    onClick={() => setFilter(key)}
                    className="flex min-h-9 shrink-0 items-center gap-2 rounded-lg px-3 text-sm whitespace-nowrap text-muted-foreground max-sm:px-2 max-sm:text-[13px] transition-colors hover:text-foreground focus-visible:-outline-offset-2 aria-pressed:bg-card aria-pressed:text-foreground aria-pressed:shadow-sheet pointer-coarse:min-h-10"
                  >
                    {mark && <span className={`size-2 rounded-full ${mark}`} />}
                    {label}
                    {mark && <span className="font-mono text-[13px]">{calls.filter((c) => toneOf(c) === key).length}</span>}
                  </button>
                ))}
              </div>
            </div>
            <Pulse calls={calls.slice(0, strip)} filter={filter} current={call} pick={show} />
          </section>
          {!call ? (
            <p className="py-6 text-center text-muted-foreground">No calls like this yet.</p>
          ) : (
            <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]">
              <ul className="flex max-h-[62dvh] flex-col overflow-y-auto rounded-[20px] border border-border bg-card shadow-xs lg:max-h-none">
                {shown.map((c) => (
                  <Row key={c.key} call={c} current={c === call} pick={() => show(c.key)} />
                ))}
              </ul>
              <Trace key={call.key} call={call} />
            </div>
          )}
        </>
      )}
    </>
  );
}

const strip = 60;
// The height says the same as the colour.
const bars: Record<Tone, string> = { ok: "h-11 bg-ok-mark/75", wait: "h-7 bg-wait-mark/80", no: "h-3.5 bg-no-mark/80", plain: "h-3.5 bg-faint/45" };

/** The last calls as a row of bars, newest at the right. The list below says the same in words. */
function Pulse({ calls, filter, current, pick }: { calls: LiveCall[]; filter: Tone | "all"; current?: LiveCall; pick: (key: number) => void }) {
  return (
    <div className="mt-6">
      <div aria-hidden="true" className="flex h-11 items-end gap-0.5">
        {Array.from({ length: strip - calls.length }, (_, i) => (
          <span key={i} className={`h-1 min-w-0 flex-1 rounded-full bg-foreground/8 ${i < strip / 2 ? "max-sm:hidden" : ""}`} />
        ))}
        {calls.toReversed().map((c) => {
          const tone = toneOf(c);
          return (
            <button
              key={c.key}
              type="button"
              tabIndex={-1}
              title={`${liveTitle(c)}: ${outcome(c.rows[0]).label}`}
              onClick={() => pick(c.key)}
              className={`group flex h-full min-w-0 flex-1 items-end ${filter !== "all" && filter !== tone ? "opacity-20" : ""}`}
            >
              <span className={`w-full rounded-[4px] transition-opacity group-hover:opacity-70 ${bars[tone]} ${c === current ? "outline-2 outline-offset-1 outline-primary" : ""}`} />
            </button>
          );
        })}
      </div>
      <p className="mt-2 flex justify-between text-[13px] text-muted-foreground">
        <span>{calls.length === 1 ? "The last call" : `The last ${calls.length} calls`}</span>
        <span>Now</span>
      </p>
    </div>
  );
}

const colours: Record<Tone, string> = { ok: "text-ok", wait: "text-wait", no: "text-destructive", plain: "text-muted-foreground" };

function Row({ call, current, pick }: { call: LiveCall; current: boolean; pick: () => void }) {
  const [row] = call.rows;
  const { label, tone } = outcome(row);
  return (
    <li className="border-b border-border last:border-0">
      <button type="button" aria-pressed={current} onClick={pick} className="flex w-full items-center gap-3.5 px-4 py-3 text-left leading-snug transition-colors hover:bg-canvas focus-visible:-outline-offset-2 aria-pressed:bg-ring-soft/60">
        <Outcome tone={tone} className="size-10 rounded-xl" />
        <span className="min-w-0 flex-1">
          <span className="block font-medium break-words tabular-nums">{liveTitle(call)}</span>
          <span className="block text-[13.5px] break-words text-muted-foreground">
            {row.agent}
            {row.event.connector && ` to ${row.event.connector}`}
          </span>
        </span>
        <span className="text-right">
          <span className={`block text-sm font-medium ${colours[tone]}`}>{label}</span>
          <span className="block text-[13px] text-muted-foreground">
            <Time at={row.event.occurred_at} date={false} />
          </span>
        </span>
      </button>
    </li>
  );
}

function Trace({ call }: { call: LiveCall }) {
  const [row] = call.rows;
  const { reservation, approval } = row.event;
  const next = reservation?.state === "IN_DOUBT" ? { href: "/approvals?view=doubt", label: "Settle it" } : approval?.state === "PENDING" ? { href: "/approvals", label: "Go to Approvals" } : null;
  return (
    <section id="call" aria-label="The call" className="flex scroll-mt-4 min-w-0 flex-col gap-6 rounded-[20px] border border-border bg-card p-5 shadow-card sm:p-6 lg:sticky lg:top-6">
      <div>
        <h2 className="text-[24px] leading-tight font-semibold tracking-[-0.03em] break-words tabular-nums">{liveTitle(call)}</h2>
        <div className="mt-3">
          <Way from={row.agent} to={row.event.connector || row.event.tool} />
        </div>
      </div>
      <Steps call={call} />
      {next && (
        <LinkButton href={next.href} look="primary">
          {next.label}
          <Icon name="arrow" className="size-4.5" />
        </LinkButton>
      )}
      {row.event.redacted_args !== undefined && <Arguments title={row.event.tool} value={row.event.redacted_args} />}
      <details className="text-sm">
        <summary className="cursor-pointer font-medium text-muted-foreground hover:text-foreground">The full record</summary>
        <div className="mt-4">
          <CallFacts row={row} />
        </div>
      </details>
    </section>
  );
}

const lines: Record<Tone, string> = { ok: "fill-ok-mark/70", wait: "fill-wait-mark/75", no: "fill-no-mark/75", plain: "fill-faint/50" };

/** Each step of a call and how long it lasted, until the next one began. */
function Steps({ call }: { call: LiveCall }) {
  const rows = call.rows.toReversed();
  const began = Date.parse(rows[0]!.event.occurred_at);
  // Two programs write these times, so a clock that is behind must not make a step negative.
  const starts = rows.map((_, i) => Math.max(...rows.slice(0, i + 1).map((r) => Date.parse(r.event.occurred_at))) - began);
  const total = starts.at(-1)!;
  const step = "grid grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)_62px] items-center gap-x-4 border-b border-border px-4 py-2.5 last:border-0";
  return (
    <Window title={`${rows[0]!.agent} · ${rows[0]!.event.id.slice(0, 8)}`}>
      <ol className="text-[13.5px]">
        {rows.length > 1 && (
          <li className={step}>
            <span className="font-medium">Whole call</span>
            <Line from={0} to={1} className="fill-primary/55" />
            <span className="text-right font-mono text-[12.5px] text-muted-foreground">{lasted(total)}</span>
          </li>
        )}
        {rows.map((r, i) => {
          const { label, tone } = outcome(r);
          const from = starts[i]!;
          const to = starts[i + 1];
          return (
            <li key={r.seq} className={step}>
              <span className="flex min-w-0 gap-2.5">
                {rows.length > 1 && <span aria-hidden="true" className="mt-0.5 h-2.5 w-2 shrink-0 border-b border-l border-faint/60" />}
                <span className="min-w-0 break-words">{label}</span>
              </span>
              <Line from={total ? from / total : 0} to={total ? (to ?? total) / total : 1} className={lines[tone]} />
              <span className="text-right font-mono text-[12.5px] text-muted-foreground">{to === undefined ? <Time at={r.event.occurred_at} date={false} /> : lasted(to - from)}</span>
              <span className={`col-span-full text-[12.5px] break-words text-muted-foreground empty:hidden ${rows.length > 1 ? "pl-4.5" : ""}`}>{why(r, i === 0)}</span>
            </li>
          );
        })}
      </ol>
    </Window>
  );
}

function Line({ from, to, className }: { from: number; to: number; className: string }) {
  const width = Math.max(to - from, 0.025);
  return (
    <svg aria-hidden="true" className="h-1.5 w-full">
      <rect width="100%" height="6" rx="3" className="fill-muted" />
      <rect x={`${Math.min(from, 1 - width) * 100}%`} width={`${width * 100}%`} height="6" rx="3" className={className} />
    </svg>
  );
}

function lasted(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)} s`;
  return s < 3600 ? `${Math.floor(s / 60)} min` : `${Math.floor(s / 3600)} h`;
}

/** What led to a step. The rules are those of the first one. */
function why({ event, decided_by }: AuditRow, first: boolean): string {
  if (decided_by) return `By ${decided_by}`;
  if (event.reservation?.state === "IN_DOUBT") return "Nobody knows whether it went through";
  if (!first && !event.deny_status) return "";
  if (event.rule_ids?.length) return `${event.rule_ids.length > 1 ? "Rules" : "Rule"} ${event.rule_ids.join(", ")}`;
  return event.deny_status ? `Code ${event.deny_status}` : "";
}
