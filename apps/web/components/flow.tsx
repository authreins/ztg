import { Mark } from "@/components/logo";

type Point = [number, number];
type Curve = [Point, Point, Point, Point];

const columns = [75, 225, 375, 525];
const inbound = columns.map((x): Curve => [[x, 36], [x, 130], [300, 110], [300, 200]]);
const outbound = columns.map((x): Curve => [[300, 300], [300, 390], [x, 370], [x, 464]]);

const path = ([a, b, c, d]: Curve) => `M${a}C${b} ${c} ${d}`;

/** The point of a cubic Bézier curve at t, from 0 to 1. */
const at = ([a, b, c, d]: Curve, t: number) =>
  [0, 1].map((i) => (1 - t) ** 3 * a[i]! + 3 * (1 - t) ** 2 * t * b[i]! + 3 * (1 - t) * t ** 2 * c[i]! + t ** 3 * d[i]!);

const calls = [
  { curve: inbound[0]!, colour: "fill-ok", seconds: 2.6, begin: 0, still: 0.55 },
  { curve: inbound[1]!, colour: "fill-wait", seconds: 4, begin: -2.2, still: 0.4 },
  { curve: inbound[2]!, colour: "fill-destructive", seconds: 3.4, begin: -1, still: 0.7 },
  { curve: inbound[3]!, colour: "fill-ok", seconds: 2.6, begin: -1.8, still: 0.3 },
  { curve: outbound[0]!, colour: "fill-ok", seconds: 2.6, begin: -2.2, still: 0.6 },
  { curve: outbound[1]!, colour: "fill-ok", seconds: 2.6, begin: -1.3, still: 0.35 },
  { curve: outbound[2]!, colour: "fill-ok", seconds: 2.6, begin: -0.5, still: 0.5 },
];

/** A picture of tool calls passing the gateway. With reduced motion, the dots stand still. Hidden on phones, which are too narrow for it. */
export function Flow() {
  return (
    <div aria-hidden="true" className="relative mx-auto hidden h-[500px] w-full max-w-[600px] sm:block">
      <div className="absolute inset-x-10 inset-y-15 rounded-full bg-radial from-ring/15 to-transparent to-70%" />
      <svg viewBox="0 0 600 500" preserveAspectRatio="none" fill="none" className="absolute inset-0 size-full">
        {[...inbound, ...outbound].map((curve) => (
          <path key={path(curve)} d={path(curve)} strokeWidth="2" className="stroke-border" />
        ))}
        {calls.map(({ curve, colour, seconds, begin, still }) => {
          const [x, y] = at(curve, still);
          return (
            <g key={path(curve)} className={colour}>
              <circle r="5" className="motion-reduce:hidden">
                <animateMotion dur={`${seconds}s`} begin={`${begin}s`} repeatCount="indefinite" path={path(curve)} />
              </circle>
              <circle r="5" cx={x} cy={y} className="hidden motion-reduce:block" />
            </g>
          );
        })}
      </svg>
      <Ends names={["Claude Code", "OpenClaw", "Hermes", "n8n"]} className="top-0" />
      <div className="absolute top-1/2 left-1/2 grid size-34 -translate-1/2 place-items-center rounded-full bg-deep text-primary-foreground shadow-card ring-10 ring-deep/8">
        <Mark className="size-16" />
      </div>
      <Ends names={["Stripe", "MCP servers", "REST APIs", "Your APIs"]} className="bottom-0" />
    </div>
  );
}

function Ends({ names, className }: { names: string[]; className: string }) {
  return (
    <ul className={`absolute inset-x-0 grid grid-cols-4 justify-items-center ${className}`}>
      {names.map((name) => (
        <li key={name} className="rounded-xl border border-border bg-card px-3 py-2 text-sm font-medium whitespace-nowrap shadow-card">
          {name}
        </li>
      ))}
    </ul>
  );
}
