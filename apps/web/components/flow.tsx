import { Mark } from "@/components/logo";

/*
 * The picture on the sign-in page: three calls reach the gate, one after the other, and are
 * allowed, held for a person, or denied. Every part runs on the SVG's own clock, so they stay
 * in step. Someone who prefers less motion gets one still scene.
 */

const seconds = 18;
const agents = [
  { name: "Claude Code", x: 104, width: 132 },
  { name: "OpenClaw", x: 278, width: 116 },
  { name: "Hermes", x: 440, width: 98 },
  { name: "n8n", x: 616, width: 70 },
];
const tools = [
  { name: "Stripe", x: 104, width: 88 },
  { name: "MCP servers", x: 278, width: 134 },
  { name: "REST APIs", x: 440, width: 116 },
  { name: "Your APIs", x: 616, width: 112 },
];
const into = (x: number) => `M${x} 84C${x} 176 360 140 360 238`;
const outOf = (x: number) => `M360 632C360 726 ${x} 690 ${x} 764`;

type Tone = "ok" | "wait" | "no";
type Scene = { from: number; agent: number; title: string; reason: string; verdicts: { at: number; tone: Tone; word: string; foot: string }[]; leaves?: number };

const scenes: [Scene, Scene, Scene] = [
  { from: 0, agent: 0, title: "Refund $42.00", reason: "Refunds up to $50.00 are allowed", verdicts: [{ at: 1.7, tone: "ok", word: "Allowed", foot: "Key read from your vault, then forgotten" }], leaves: 2.2 },
  {
    from: 6,
    agent: 1,
    title: "Refund $250.00",
    reason: "Above $50.00, a person decides",
    verdicts: [
      { at: 1.7, tone: "wait", word: "Held", foot: "Waiting for Ann" },
      { at: 3.7, tone: "ok", word: "Approved", foot: "Ann said yes, for this one call" },
    ],
    leaves: 4,
  },
  { from: 12, agent: 3, title: "Payout $9,000.00", reason: "Payouts are blocked", verdicts: [{ at: 1.7, tone: "no", word: "Denied", foot: "Nothing was sent, and no key was read" }] },
];

const fills: Record<Tone, string> = { ok: "fill-ok", wait: "fill-wait", no: "fill-destructive" };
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

function Travel({ path, from, to, className }: { path: string; from: number; to: number; className: string }) {
  const at = (s: number) => (s / seconds).toFixed(4);
  const ease = "0 0 1 1;.4 0 .3 1;0 0 1 1";
  return (
    <g opacity="0">
      <During from={from} to={to + 0.35} />
      <g>
        <animateMotion dur={`${seconds}s`} repeatCount="indefinite" path={path} calcMode="spline" keyPoints="0;0;1;1" keyTimes={`0;${at(from)};${at(to)};1`} keySplines={ease} />
        <circle r="15" className="fill-white/25" />
        <circle r="8" className="fill-white" />
        <circle r="5" className={className} />
      </g>
    </g>
  );
}

function Ticket({ scene, still }: { scene: Scene; still?: boolean }) {
  const end = scene.from + seconds / scenes.length + 1; // until the next one arrives, so the card is never empty
  return (
    <g opacity={still ? 1 : 0}>
      {!still && <During from={scene.from + 0.9} to={end} />}
      <text x="170" y="456" className="fill-muted-foreground text-[16px] font-medium">
        {agents[scene.agent]!.name}, example
      </text>
      <text x="170" y="506" className="fill-foreground text-[36px] font-semibold tracking-[-0.03em] tabular-nums">
        {scene.title}
      </text>
      <text x="170" y="538" className="fill-muted-foreground text-[17px]">
        {scene.reason}
      </text>
      {(still ? scene.verdicts.slice(0, 1) : scene.verdicts).map(({ at, tone, word, foot }, i, all) => (
        <g key={word} opacity={still ? 1 : 0}>
          {!still && <During from={scene.from + at} to={all[i + 1] ? scene.from + all[i + 1]!.at + 0.3 : end} />}
          <rect x={550 - (word.length * 9 + 30)} y="434" width={word.length * 9 + 30} height="32" rx="16" className={softs[tone]} />
          <text x={550 - (word.length * 9 + 30) / 2} y="455.5" textAnchor="middle" className={`text-[15px] font-semibold ${fills[tone]}`}>
            {word}
          </text>
          <circle cx="178" cy="592" r="6" className={fills[tone]} />
          <text x="196" y="598" className="fill-foreground text-[16px] font-medium">
            {foot}
          </text>
        </g>
      ))}
    </g>
  );
}

function Ends({ items, y }: { items: typeof agents; y: number }) {
  return items.map(({ name, x, width }) => (
    <g key={name}>
      <rect x={x - width / 2} y={y - 23} width={width} height="46" rx="15" className="fill-white" />
      <text x={x} y={y + 6} textAnchor="middle" className="fill-foreground text-[17px] font-medium">
        {name}
      </text>
    </g>
  ));
}

/** The gate itself: the two posts of the logo, tall as the page, with light between them. */
export function Gate() {
  return (
    <svg aria-hidden="true" viewBox="0 0 720 860" preserveAspectRatio="xMidYMid slice" className="absolute inset-0 size-full">
      <defs>
        <linearGradient id="post" x1="0" x2="1" y1="0" y2="0">
          <stop offset="0" stopColor="#fff" stopOpacity=".05" />
          <stop offset="1" stopColor="#fff" stopOpacity=".2" />
        </linearGradient>
        <linearGradient id="post-far" x1="1" x2="0" y1="0" y2="0">
          <stop offset="0" stopColor="#fff" stopOpacity=".05" />
          <stop offset="1" stopColor="#fff" stopOpacity=".2" />
        </linearGradient>
        <radialGradient id="light">
          <stop offset="0" stopColor="#cfe0ff" stopOpacity=".75" />
          <stop offset=".45" stopColor="#8fb4ff" stopOpacity=".32" />
          <stop offset="1" stopColor="#8fb4ff" stopOpacity="0" />
        </radialGradient>
      </defs>
      <ellipse cx="360" cy="300" rx="430" ry="400" fill="url(#light)" />
      <path d="M-400 268h550v72h-550z" fill="url(#post)" />
      <path d="M570 268h550v72H570z" fill="url(#post-far)" />
      <path d="M150-400h72v1700h-72z" fill="url(#post)" />
      <path d="M498-400h72v1700h-72z" fill="url(#post-far)" />
      <path d="M222-400v1700M498-400v1700" stroke="#fff" strokeOpacity=".28" />
    </svg>
  );
}

export function Flow({ className = "" }: { className?: string }) {
  const [, held] = scenes;
  return (
    <svg aria-hidden="true" viewBox="0 0 720 860" className={className}>
      <g fill="none" strokeWidth="1.5" className="stroke-white/45">
        {agents.map(({ x }) => (
          <path key={x} d={into(x)} />
        ))}
        {tools.map(({ x }) => (
          <path key={x} d={outOf(x)} />
        ))}
        <path d="M360 366v50" />
      </g>
      <Ends items={agents} y={62} />
      <Ends items={tools} y={786} />

      <rect x="294" y="238" width="132" height="132" rx="40" className="fill-white/20" />
      <rect x="302" y="246" width="116" height="116" rx="33" className="fill-deep" />
      <path d="M335 247.5h50a32 32 0 0 1 30 21" fill="none" strokeWidth="1.5" strokeLinecap="round" className="stroke-white/35" />
      <svg x="330" y="274" width="60" height="60" className="text-white">
        <Mark className="size-full" />
      </svg>

      <rect x="146" y="424" width="428" height="212" rx="28" className="fill-ring/25" />
      <rect x="142" y="410" width="436" height="216" rx="28" className="fill-white" />
      <path d="M170 564h380" className="stroke-border" />

      <g className="motion-reduce:hidden">
        {scenes.map((scene) => (
          <g key={scene.from}>
            <Travel path={into(agents[scene.agent]!.x)} from={scene.from + 0.05} to={scene.from + 1} className="fill-ring" />
            <Ticket scene={scene} />
            {scene.leaves && <Travel path={outOf(tools[0]!.x)} from={scene.from + scene.leaves} to={scene.from + scene.leaves + 1.1} className="fill-ok" />}
          </g>
        ))}
      </g>
      <g className="hidden motion-reduce:block">
        <Ticket scene={held} still />
      </g>
    </svg>
  );
}
