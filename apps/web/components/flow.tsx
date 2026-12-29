"use client";

import { useEffect, useState } from "react";
import { Icon, type IconName } from "@/components/icon";
import { Mark } from "@/components/logo";

/*
 * Connected gateway diagram on the sign-in page, synced with authreins.com.
 * Uses pure React state + CSS transitions (zero extra runtime packages).
 */

type Tone = "ok" | "wait" | "no";
type NodeItem = { name: string; icon: IconName; cx: number };

const tools: [NodeItem, NodeItem, NodeItem, NodeItem] = [
  { name: "Stripe", icon: "card", cx: 50 },
  { name: "MCP", icon: "server", cx: 150 },
  { name: "REST APIs", icon: "code", cx: 250 },
  { name: "Your APIs", icon: "connectors", cx: 350 },
];

const agents: [NodeItem, NodeItem, NodeItem, NodeItem] = [
  { name: "Claude Code", icon: "terminal", cx: 50 },
  { name: "OpenClaw", icon: "agents", cx: 150 },
  { name: "Hermes", icon: "send", cx: 250 },
  { name: "n8n", icon: "nodes", cx: 350 },
];

type Frame = {
  id: string;
  agentIdx: number;
  toolIdx: number;
  tone: Tone;
  badge: string;
  title: string;
  note: string;
  allowed: number;
  heldCount: number;
  denied: number;
  changed: "allowed" | "held" | "denied";
  committedCents: number;
  reservedCents: number;
  capNote: string;
  forwarded: boolean;
};

const frames: [Frame, Frame, Frame, Frame, Frame] = [
  {
    id: "allow-35",
    agentIdx: 0,
    toolIdx: 0,
    tone: "ok",
    badge: "Allowed",
    title: "Refund $35.00",
    note: "Under $50 · key wiped after call",
    allowed: 1210,
    heldCount: 61,
    denied: 14,
    changed: "allowed",
    committedCents: 675_00,
    reservedCents: 0,
    capNote: "$675 / $1,000",
    forwarded: true,
  },
  {
    id: "hold-250",
    agentIdx: 1,
    toolIdx: 0,
    tone: "wait",
    badge: "Held",
    title: "Refund $250.00",
    note: "Above $50 · waiting for approval",
    allowed: 1210,
    heldCount: 62,
    denied: 14,
    changed: "held",
    committedCents: 675_00,
    reservedCents: 250_00,
    capNote: "$675 + $250 held",
    forwarded: false,
  },
  {
    id: "approve-250",
    agentIdx: 1,
    toolIdx: 0,
    tone: "ok",
    badge: "Approved",
    title: "Refund $250.00",
    note: "Approved once · sent to Stripe",
    allowed: 1211,
    heldCount: 61,
    denied: 14,
    changed: "allowed",
    committedCents: 925_00,
    reservedCents: 0,
    capNote: "$925 / $1,000",
    forwarded: true,
  },
  {
    id: "deny-payout",
    agentIdx: 3,
    toolIdx: 0,
    tone: "no",
    badge: "Denied",
    title: "Payout $4,999",
    note: "Blocked · nothing sent to Stripe",
    allowed: 1211,
    heldCount: 61,
    denied: 15,
    changed: "denied",
    committedCents: 925_00,
    reservedCents: 0,
    capNote: "$925 / $1,000",
    forwarded: false,
  },
  {
    id: "deny-race",
    agentIdx: 2,
    toolIdx: 0,
    tone: "no",
    badge: "Cap Held",
    title: "20x $100 burst",
    note: "Daily cap held · $0 overshoot",
    allowed: 1211,
    heldCount: 61,
    denied: 35,
    changed: "denied",
    committedCents: 925_00,
    reservedCents: 0,
    capNote: "$925 / $1,000",
    forwarded: false,
  },
];

const tonePill: Record<Tone, string> = {
  ok: "bg-ok-soft text-ok",
  wait: "bg-wait-soft text-wait",
  no: "bg-destructive-soft text-destructive",
};
const toneBorder: Record<Tone, string> = {
  ok: "border-ok-mark/45",
  wait: "border-wait-mark/50",
  no: "border-no-mark/45",
};

const bottomPath = (cx: number) => `M ${cx} 56 C ${cx} 26 200 32 200 0`;
const topPath = (cx: number) => `M 200 56 C 200 24 ${cx} 30 ${cx} 0`;

export function Flow({ className = "" }: { className?: string }) {
  const [step, setStep] = useState(0);
  const [paused, setPaused] = useState(false);

  useEffect(() => {
    if (paused) return;
    const timer = setInterval(() => {
      setStep((prev) => (prev + 1) % frames.length);
    }, 3400);
    return () => clearInterval(timer);
  }, [paused]);

  const current = frames[step] ?? frames[0];
  const activeAgent = agents[current.agentIdx] ?? agents[0];
  const activeTool = tools[current.toolIdx] ?? tools[0];
  const committedPct = Math.round((current.committedCents / 1000_00) * 100);
  const reservedPct = Math.round(((current.committedCents + current.reservedCents) / 1000_00) * 100);

  return (
    <div className={`relative ${className}`}>
      <div className="relative overflow-hidden rounded-[24px] border border-border bg-card p-4 shadow-card sm:p-5">
        <p className="mb-2 font-mono text-[10.5px] font-medium tracking-wider text-faint uppercase">Upstream tools</p>
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          {tools.map(({ name, icon }, idx) => {
            const hit = current.forwarded && idx === current.toolIdx;
            return (
              <div
                key={name}
                className={`flex items-center justify-center gap-1.5 rounded-xl border px-2 py-2 text-[12.5px] font-medium whitespace-nowrap transition-all duration-300 ${
                  hit ? "scale-[1.02] border-ok-mark/60 bg-ok-soft/60 text-foreground shadow-xs" : "border-border bg-card text-muted-foreground"
                }`}
              >
                <Icon name={icon} className={`size-3.5 ${hit ? "text-ok" : "text-foreground/70"}`} />
                <span>{name}</span>
              </div>
            );
          })}
        </div>

        {/* Connected Top SVG Curves */}
        <div className="relative h-14 w-full">
          <svg viewBox="0 0 400 56" preserveAspectRatio="none" className="size-full" aria-hidden="true">
            {tools.map(({ cx }, idx) => (
              <path
                key={cx}
                d={topPath(cx)}
                fill="none"
                stroke={current.forwarded && idx === current.toolIdx ? "#0b8f68" : "#e7e7ec"}
                strokeWidth={current.forwarded && idx === current.toolIdx ? 2.25 : 1.5}
              />
            ))}
            {current.forwarded && (
              <path
                key={`top-beam-${current.id}`}
                d={topPath(activeTool.cx)}
                fill="none"
                stroke="#0b8f68"
                strokeWidth="3.5"
                strokeLinecap="round"
                className="animate-beam-out"
              />
            )}
          </svg>
          {!current.forwarded && (
            <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
              <span className={`rounded-full px-2.5 py-0.5 font-mono text-[11px] font-semibold shadow-xs ${tonePill[current.tone]}`}>
                {current.tone === "wait" ? "Held at gateway" : "Blocked at gateway"}
              </span>
            </div>
          )}
        </div>

        {/* Center Gateway Bar */}
        <div className={`relative rounded-2xl border bg-canvas/55 p-3.5 transition-colors duration-300 sm:p-4 ${toneBorder[current.tone]}`}>
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex min-w-0 items-center gap-3">
              <div className="grid size-11 shrink-0 place-items-center rounded-xl border border-primary/25 bg-card shadow-xs">
                <Mark className="size-6 text-primary" />
              </div>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-[14.5px] font-semibold tracking-tight tabular-nums text-foreground">{current.title}</span>
                  <span className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${tonePill[current.tone]}`}>{current.badge}</span>
                </div>
                <p className="mt-0.5 text-[12.5px] text-muted-foreground">
                  <span className="font-medium text-foreground/80">{activeAgent.name}</span> · {current.note}
                </p>
              </div>
            </div>

            <div className="flex shrink-0 flex-col gap-1.5 border-t border-border pt-2.5 sm:w-[192px] sm:border-t-0 sm:border-l sm:pt-0 sm:pl-3.5">
              <div className="flex items-center justify-between gap-2 text-[11.5px] tabular-nums">
                <span className={`rounded px-1.5 py-0.5 font-mono font-semibold transition-colors ${current.changed === "allowed" ? "bg-ok-soft text-ok" : "text-ok"}`}>
                  {current.allowed.toLocaleString("en-US")} ok
                </span>
                <span className={`rounded px-1.5 py-0.5 font-mono font-semibold transition-colors ${current.changed === "held" ? "bg-wait-soft text-wait" : "text-wait"}`}>
                  {current.heldCount} held
                </span>
                <span className={`rounded px-1.5 py-0.5 font-mono font-semibold transition-colors ${current.changed === "denied" ? "bg-destructive-soft text-destructive" : "text-destructive"}`}>
                  {current.denied} no
                </span>
              </div>

              <div className="relative h-1.5 w-full overflow-hidden rounded-full bg-foreground/10">
                <div className="absolute inset-y-0 left-0 rounded-full bg-wait-mark transition-all duration-500" style={{ width: `${reservedPct}%` }} />
                <div className="absolute inset-y-0 left-0 rounded-full bg-primary transition-all duration-500" style={{ width: `${committedPct}%` }} />
              </div>

              <div className="flex items-center justify-between font-mono text-[11px] text-muted-foreground tabular-nums">
                <span>24h cap</span>
                <span className="font-medium text-foreground">{current.capNote}</span>
              </div>
            </div>
          </div>
        </div>

        {/* Connected Bottom SVG Curves */}
        <div className="relative h-14 w-full">
          <svg viewBox="0 0 400 56" preserveAspectRatio="none" className="size-full" aria-hidden="true">
            {agents.map(({ cx }, idx) => (
              <path
                key={cx}
                d={bottomPath(cx)}
                fill="none"
                stroke={idx === current.agentIdx ? "#8826D9" : "#e7e7ec"}
                strokeWidth={idx === current.agentIdx ? 2.25 : 1.5}
              />
            ))}
            <path
              key={`bottom-beam-${current.id}`}
              d={bottomPath(activeAgent.cx)}
              fill="none"
              stroke="#8826D9"
              strokeWidth="3.5"
              strokeLinecap="round"
              className="animate-beam"
            />
          </svg>
        </div>

        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          {agents.map(({ name, icon }, idx) => {
            const active = idx === current.agentIdx;
            return (
              <div
                key={name}
                className={`flex items-center justify-center gap-1.5 rounded-xl border px-2 py-2 text-[12px] font-medium whitespace-nowrap transition-colors ${
                  active ? "border-primary bg-ring-soft/65 text-foreground shadow-xs" : "border-border bg-card text-muted-foreground"
                }`}
              >
                <Icon name={icon} className={`size-3.5 shrink-0 ${active ? "text-primary" : "text-foreground/70"}`} />
                <span>{name}</span>
              </div>
            );
          })}
        </div>
        <p className="mt-2 font-mono text-[10.5px] font-medium tracking-wider text-faint uppercase">AI agents</p>
      </div>

      <div className="mt-3 flex items-center justify-center gap-2">
        {frames.map((frame, idx) => (
          <button
            key={frame.id}
            type="button"
            onClick={() => {
              setStep(idx);
              setPaused(true);
            }}
            aria-label={`Show step ${idx + 1}: ${frame.title}`}
            className={`h-2 rounded-full transition-all ${idx === step ? "w-6 bg-primary" : "w-2 bg-border hover:bg-faint/50"}`}
          />
        ))}
        <button
          type="button"
          onClick={() => setPaused((p) => !p)}
          className="ml-2 inline-flex items-center gap-1.5 rounded-md border border-border bg-card px-2.5 py-0.5 font-mono text-[11.5px] text-muted-foreground hover:text-foreground"
        >
          <span className={`size-1.5 rounded-full ${paused ? "bg-wait-mark" : "bg-ok-mark"}`} />
          {paused ? "Play" : "Pause"}
        </button>
      </div>
    </div>
  );
}
