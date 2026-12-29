import { Icon, type IconName } from "@/components/icon";
import { Mark } from "@/components/logo";

/*
 * The picture on the sign-in page: tools above, agents below, and calls that travel up
 * from the agents through the gate. The card at the right follows three of them, which are allowed, held
 * for a person, or denied. Every part runs on the SVG's own clock, so they stay in step.
 * Someone who prefers less motion gets one still scene.
 */

const seconds = 18;
type End = { name: string; icon: IconName; x: number; width: number };
const agents: [End, End, End, End] = [
  { name: "Claude Code", icon: "terminal", x: 193, width: 174 },
  { name: "OpenClaw", icon: "agents", x: 382, width: 156 },
  { name: "Hermes", icon: "send", x: 553, width: 138 },
  { name: "n8n", icon: "nodes", x: 704, width: 116 },
];
const tools: [End, End, End, End] = [
  { name: "Stripe", icon: "card", x: 158, width: 128 },
  { name: "MCP servers", icon: "server", x: 334, width: 174 },
  { name: "REST APIs", icon: "code", x: 528, width: 160 },
  { name: "Your APIs", icon: "connectors", x: 718, width: 156 },
];
const into = (x: number) => `M${x} 752C${x} 596 440 620 440 482`;
const outOf = (x: number) => `M440 322C440 176 ${x} 214 ${x} 92`;

type Tone = "ok" | "wait" | "no";
type Scene = { from: number; agent: End; title: string; reason: string; verdicts: { at: number; tone: Tone; word: string; foot: string }[]; leaves?: number };

const scenes: [Scene, Scene, Scene] = [
  { from: 0, agent: agents[0], title: "Refund $42.00", reason: "Under $50.00, allowed", verdicts: [{ at: 1.7, tone: "ok", word: "Allowed", foot: "Key read, then forgotten" }], leaves: 2.2 },
  {
    from: 6,
    agent: agents[1],
    title: "Refund $250.00",
    reason: "Above $50.00, a person decides",
    verdicts: [
      { at: 1.7, tone: "wait", word: "Held", foot: "Waiting for Ann" },
      { at: 3.7, tone: "ok", word: "Approved", foot: "Ann said yes, once" },
    ],
    leaves: 4,
  },
  { from: 12, agent: agents[3], title: "Payout $9,000.00", reason: "Payouts are blocked", verdicts: [{ at: 1.7, tone: "no", word: "Denied", foot: "Nothing was sent" }] },
];

const fills: Record<Tone, string> = { ok: "fill-ok", wait: "fill-wait", no: "fill-destructive" };
const marks: Record<Tone, string> = { ok: "fill-ok-mark", wait: "fill-wait-mark", no: "fill-no-mark" };
const softs: Record<Tone, string> = { ok: "fill-ok-soft", wait: "fill-wait-soft", no: "fill-destructive-soft" };

/** Visible between two moments, with a short fade. What ends after the last second ends in the next round. */
function During({ from, to }: { from: number; to: number }) {
  const at = (s: number) => (s / seconds).toFixed(4);
  if (to > seconds) {
    const end = to - seconds;
    return <animate attributeName="opacity" dur={`${seconds}s`} repeatCount="indefinite" values="1;1;0;0;1;1" keyTimes={`0;${at(end - 0.3)};${at(end)};${at(from)};${at(from + 0.3)};1`} />;
  }
  return <animate attributeName="opacity" dur={`${seconds}s`} repeatCount="indefinite" values="0;0;1;1;0;0" keyTimes={`0;${at(from)};${at(from + 0.3)};${at(to - 0.3)};${at(to)};1`} />;
}

function Dot({ className, size = 3.5 }: { className: string; size?: number }) {
  return (
    <g className={className}>
      <circle r={size * 2.4} opacity=".16" />
      <circle r={size} />
    </g>
  );
}

/** The call that the card is about. */
function Travel({ path, from, to, className }: { path: string; from: number; to: number; className: string }) {
  const at = (s: number) => (s / seconds).toFixed(4);
  return (
    <g opacity="0">
      <During from={from} to={to + 0.35} />
      <g>
        <animateMotion dur={`${seconds}s`} repeatCount="indefinite" path={path} calcMode="spline" keyPoints="0;0;1;1" keyTimes={`0;${at(from)};${at(to)};1`} keySplines="0 0 1 1;.4 0 .3 1;0 0 1 1" />
        <Dot className={className} size={5} />
      </g>
    </g>
  );
}

/** Other calls on the same line. Each line has its own pace, so that they never march in step. */
function Traffic({ path, pace, dots, className }: { path: string; pace: number; dots: number[]; className: string }) {
  return dots.map((part) => (
    <g key={part} opacity="0">
      <animate attributeName="opacity" dur={`${pace}s`} begin={`${-part * pace}s`} repeatCount="indefinite" values="0;.75;.75;0" keyTimes="0;.15;.8;1" />
      <animateMotion dur={`${pace}s`} begin={`${-part * pace}s`} repeatCount="indefinite" path={path} />
      <Dot className={className} />
    </g>
  ));
}
const paces = [
  { pace: 7, dots: [0.08, 0.42, 0.55] },
  { pace: 5.5, dots: [0.2, 0.31, 0.74, 0.9] },
  { pace: 8, dots: [0.12, 0.6, 0.68] },
  { pace: 6.3, dots: [0.35, 0.82] },
];

function Ends({ items, y }: { items: End[]; y: number }) {
  return items.map(({ name, icon, x, width }) => (
    <g key={name} transform={`translate(${x - width / 2} ${y})`}>
      <Panel width={width} height={56} radius={18} />
      <rect x="9" y="9" width="38" height="38" rx="11" className="fill-canvas" />
      <svg x="18" y="18" width="20" height="20" className="text-foreground">
        <Icon name={icon} className="size-full" />
      </svg>
      <text x="58" y="34" className="fill-foreground text-[16.5px]">
        {name}
      </text>
    </g>
  ));
}

function Panel({ width, height, radius = 22 }: { width: number; height: number; radius?: number }) {
  return <rect width={width} height={height} rx={radius} filter="url(#lift)" className="fill-white stroke-border" />;
}

const card = { x: 612, width: 262 };

function Ticket({ scene, still }: { scene: Scene; still?: boolean }) {
  const end = scene.from + seconds / scenes.length + 1; // until the next one arrives, so the card is never empty
  return (
    <g opacity={still ? 1 : 0}>
      {!still && <During from={scene.from + 0.9} to={end} />}
      <text x="22" y="38" className="fill-muted-foreground text-[15px]">
        {scene.agent.name}
      </text>
      <text x="22" y="84" className="fill-foreground text-[25px] font-semibold tracking-[-0.03em] tabular-nums">
        {scene.title}
      </text>
      <text x="22" y="110" className="fill-muted-foreground text-[14.5px]">
        {scene.reason}
      </text>
      {(still ? scene.verdicts.slice(0, 1) : scene.verdicts).map(({ at, tone, word, foot }, i, all) => {
        const width = word.length * 7.6 + 24;
        return (
          <g key={word} opacity={still ? 1 : 0}>
            {!still && <During from={scene.from + at} to={all[i + 1] ? scene.from + all[i + 1]!.at + 0.3 : end} />}
            <rect x={card.width - 18 - width} y="20" width={width} height="27" rx="13.5" className={softs[tone]} />
            <text x={card.width - 18 - width / 2} y="38" textAnchor="middle" className={`text-[13.5px] font-medium ${fills[tone]}`}>
              {word}
            </text>
            <circle cx="27" cy="149" r="4" className={marks[tone]} />
            <text x="40" y="154" className="fill-foreground text-[14.5px]">
              {foot}
            </text>
          </g>
        );
      })}
    </g>
  );
}

const counts: [string, string, string][] = [
  ["Calls", "1,284", "fill-foreground"],
  ["Allowed", "1,209", "fill-ok"],
  ["Held", "61", "fill-wait"],
  ["Denied", "14", "fill-destructive"],
];

export function Flow({ className = "" }: { className?: string }) {
  const [, held] = scenes;
  return (
    <svg aria-hidden="true" viewBox="0 0 880 900" className={`overflow-visible ${className}`}>
      <defs>
        <radialGradient id="light">
          <stop offset="0" stopColor="#5548e0" stopOpacity=".15" />
          <stop offset=".5" stopColor="#5548e0" stopOpacity=".055" />
          <stop offset="1" stopColor="#5548e0" stopOpacity="0" />
        </radialGradient>
        <filter id="lift" x="-20%" y="-20%" width="140%" height="170%">
          <feDropShadow dx="0" dy="10" stdDeviation="12" floodColor="#4b3ebe" floodOpacity=".1" />
        </filter>
      </defs>
      <ellipse cx="440" cy="402" rx="300" ry="280" fill="url(#light)" />
      <g fill="none" strokeWidth="1.75">
        {agents.map(({ x }) => (
          <path key={x} d={into(x)} className="stroke-foreground/10" />
        ))}
        {tools.map(({ x }) => (
          <path key={x} d={outOf(x)} className="stroke-primary/20" />
        ))}
      </g>
      <svg x="394" y="353" width="92" height="92" className="text-primary">
        <Mark className="size-full" />
      </svg>

      <g className="motion-reduce:hidden">
        {paces.map(({ pace, dots }, i) => (
          <g key={pace}>
            <Traffic path={into(agents[i]!.x)} pace={pace} dots={dots} className="fill-faint" />
            <Traffic path={outOf(tools[3 - i]!.x)} pace={pace} dots={dots} className="fill-primary" />
          </g>
        ))}
        {scenes.map(({ from, agent, verdicts, leaves }) => (
          <g key={from}>
            <Travel path={into(agent.x)} from={from + 0.05} to={from + 1.2} className={marks[verdicts[0]!.tone]} />
            {leaves && <Travel path={outOf(tools[0].x)} from={from + leaves} to={from + leaves + 1.3} className={marks.ok} />}
          </g>
        ))}
      </g>

      <Ends items={tools} y={36} />
      <Ends items={agents} y={752} />

      <g transform="translate(8 236)">
        <Panel width={232} height={190} />
        <circle cx="27" cy="33" r="4" className="fill-ok-mark" />
        <text x="40" y="38" className="fill-muted-foreground text-[15px]">
          Today
        </text>
        {counts.map(([name, count, colour], i) => (
          <g key={name}>
            <text x="22" y={74 + i * 31} className="fill-muted-foreground text-[15px]">
              {name}
            </text>
            <text x="210" y={74 + i * 31} textAnchor="end" className={`font-mono text-[15.5px] ${colour}`}>
              {count}
            </text>
          </g>
        ))}
      </g>
      <g transform="translate(8 446)">
        <Panel width={232} height={118} />
        <text x="22" y="36" className="fill-muted-foreground text-[15px]">
          Refund limit
        </text>
        <rect x="22" y="54" width="188" height="7" rx="3.5" className="fill-foreground/7" />
        <rect x="22" y="54" width="120" height="7" rx="3.5" className="fill-primary" />
        <text x="22" y="92" className="fill-foreground font-mono text-[13.5px]">
          $640.00 of $1,000.00
        </text>
      </g>
      <g transform={`translate(${card.x} 312)`}>
        <Panel width={card.width} height={178} />
        <path d="M22 129h218" className="stroke-border" />
        <g className="motion-reduce:hidden">
          {scenes.map((scene) => (
            <Ticket key={scene.from} scene={scene} />
          ))}
        </g>
        <g className="hidden motion-reduce:block">
          <Ticket scene={held} still />
        </g>
      </g>
      <text x="440" y="862" textAnchor="middle" className="fill-faint font-mono text-[13px]">
        Example traffic
      </text>
    </svg>
  );
}
