import { Icon, type IconName } from "@/components/icon";
import { Mark } from "@/components/logo";

/*
 * The picture on the sign-in page: tools above, agents below, and requests that travel up from
 * an agent to the gate. There each one gets its answer: it goes on to its tool, waits for a person
 * first, or bounces back. The card at the right follows three of them. Every part runs on the
 * SVG's own clock, so they stay in step. Someone who prefers less motion gets one still scene.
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
const back = (x: number) => `M440 468V482C440 620 ${x} 596 ${x} 752`;

type Tone = "ok" | "wait" | "no";
type Scene = { from: number; agent: End; title: string; reason: string; verdicts: { at: number; tone: Tone; word: string; foot: string }[] };

const scenes: [Scene, Scene, Scene] = [
  { from: 0, agent: agents[0], title: "Refund $42.00", reason: "Under $50.00, allowed", verdicts: [{ at: 1.7, tone: "ok", word: "Allowed", foot: "Key read, then forgotten" }] },
  {
    from: 6,
    agent: agents[1],
    title: "Refund $250.00",
    reason: "Above $50.00, a person decides",
    verdicts: [
      { at: 1.7, tone: "wait", word: "Held", foot: "Waiting for Ann" },
      { at: 3.7, tone: "ok", word: "Approved", foot: "Ann said yes, once" },
    ],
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

/** What the gate says, on the request itself: a tick, a clock or a cross. */
function Badge({ tone }: { tone: Tone }) {
  return (
    <>
      <circle r="17" opacity=".16" className={marks[tone]} />
      <circle r="10" className={marks[tone]} />
      <path d={signs[tone]} fill="none" strokeWidth="2.25" strokeLinecap="round" strokeLinejoin="round" className="stroke-white" />
    </>
  );
}
const signs: Record<Tone, string> = { ok: "M-4.2 .3-1.3 3.2 4.3-3", wait: "M0-4.5V.3L3 2.2", no: "M-3.3-3.3 3.3 3.3M3.3-3.3-3.3 3.3" };

/** One stretch of a way, once per round, moving for all of its time or only at first. It starts in the round before, so that the picture is never empty. */
function Travel({ path, start, takes, moves = takes, reach = 1, children }: { path: string; start: number; takes: number; moves?: number; reach?: number; children: React.ReactNode }) {
  const at = (s: number) => (s / seconds).toFixed(4);
  const clock = { dur: `${seconds}s`, begin: `${start - seconds}s`, repeatCount: "indefinite" };
  return (
    <g opacity="0">
      <animate attributeName="opacity" {...clock} values="0;1;1;0;0" keyTimes={`0;${at(0.12)};${at(takes)};${at(takes + 0.25)};1`} />
      <animateMotion {...clock} path={path} calcMode="spline" keyPoints={`0;${reach};${reach}`} keyTimes={`0;${at(moves)};1`} keySplines={reach < 1 ? "0 .6 .4 1;0 0 1 1" : ".35 0 .45 1;0 0 1 1"} />
      {children}
    </g>
  );
}

/** A ring that opens where a request arrives, or where it is turned away. */
function Ring({ x, y, start, tone }: { x: number; y: number; start: number; tone: Tone }) {
  const clock = { dur: `${seconds}s`, begin: `${start - seconds}s`, repeatCount: "indefinite", keyTimes: `0;${(0.7 / seconds).toFixed(4)};1` };
  return (
    <circle cx={x} cy={y} r="8" opacity="0" className={marks[tone]}>
      <animate attributeName="r" {...clock} values="8;34;34" />
      <animate attributeName="opacity" {...clock} values=".4;0;0" />
    </circle>
  );
}

type Asked = { start: number; agent: End; tool: End; answers: { at: number; tone: Tone }[] };

/** The whole way of one request: to the gate, its answers there, and on to the tool or back. */
function Request({ start, agent, tool, answers }: Asked) {
  const [answer, later] = answers;
  if (!answer) return null;
  const last = later ?? answer;
  const waits = later && later.at - answer.at;
  return (
    <>
      <Travel path={`${into(agent.x)}V${last.tone === "no" ? 468 : 446}`} start={start} takes={answer.at - 0.1}>
        <circle r="11" opacity=".16" className="fill-faint" />
        <circle r="4.5" className="fill-faint" />
      </Travel>
      {waits && (
        <Travel path="M440 456 488 456" start={start + answer.at} takes={waits} moves={0.5}>
          <Badge tone={answer.tone} />
        </Travel>
      )}
      {last.tone === "no" ? (
        <>
          <Ring x={440} y={468} start={start + last.at} tone="no" />
          <Travel path={back(agent.x)} start={start + last.at} takes={1.7} reach={0.42}>
            <Badge tone="no" />
          </Travel>
        </>
      ) : (
        <>
          <Travel path={`${waits ? "M488 456 " : "M"}440 420V322${outOf(tool.x).slice("M440 322".length)}`} start={start + last.at} takes={2}>
            <Badge tone="ok" />
          </Travel>
          <Ring x={tool.x} y={92} start={start + last.at + 2} tone="ok" />
        </>
      )}
    </>
  );
}

/** The other requests of a round. Uneven gaps and mixed ends, so that it looks like real traffic. */
const others: [start: number, agent: number, tool: number, tone: Tone][] = [
  [0.4, 2, 1, "ok"],
  [1.2, 3, 2, "no"],
  [2, 1, 3, "ok"],
  [2.7, 2, 2, "ok"],
  [3.6, 0, 1, "ok"],
  [4.4, 3, 3, "ok"],
  [6.1, 2, 2, "no"],
  [7, 3, 1, "ok"],
  [7.8, 0, 0, "ok"],
  [8.7, 2, 3, "ok"],
  [9.5, 1, 1, "no"],
  [10.3, 0, 2, "ok"],
  [12.1, 2, 1, "ok"],
  [13, 1, 3, "ok"],
  [13.8, 0, 2, "no"],
  [14.6, 2, 0, "ok"],
  [15.5, 3, 3, "ok"],
  [16.3, 1, 1, "ok"],
];
const early = 0.8; // so that the request is on its way before its card appears
const requests: Asked[] = [
  ...scenes.map(({ from, agent, verdicts }) => ({ start: from - early, agent, tool: tools[0], answers: verdicts.map(({ at, tone }) => ({ at: at + early, tone })) })),
  ...others.map(([start, agent, tool, tone]) => ({ start, agent: agents[agent]!, tool: tools[tool]!, answers: [{ at: 2.5, tone }] })),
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
      <g className="motion-reduce:hidden">
        {requests.map((request) => (
          <Request key={request.start} {...request} />
        ))}
      </g>
      <g className="hidden motion-reduce:block">
        <g transform={`translate(${(440 + tools[0].x) / 2} 198)`}>
          <Badge tone="ok" />
        </g>
        <g transform="translate(488 456)">
          <Badge tone="wait" />
        </g>
        <g transform={`translate(${(440 + agents[3].x) / 2} 610)`}>
          <Badge tone="no" />
        </g>
      </g>
      <svg x="394" y="353" width="92" height="92" className="text-primary">
        <Mark className="size-full" />
      </svg>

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
