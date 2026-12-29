import { Icon, type IconName } from "@/components/icon";
import type { Summary } from "@/lib/types";

export const parts: { key: "allowed" | "needs_approval" | "blocked" | "limits"; title: string; icon: IconName; colour: string }[] = [
  { key: "allowed", title: "Allowed", icon: "check", colour: "bg-ok-soft text-ok" },
  { key: "needs_approval", title: "Asks a person", icon: "person", colour: "bg-wait-soft text-wait" },
  { key: "blocked", title: "Denied", icon: "cross", colour: "bg-destructive-soft text-destructive" },
  { key: "limits", title: "Limits", icon: "limit", colour: "bg-ring-soft text-primary" },
];

/** What an agent may do, in the words that ztg-control makes from the compiled rules. */
export function Surface({ summary }: { summary: Summary }) {
  return (
    <div>
      {parts.map(({ key, title, icon, colour }) => (
        <section key={key} className="grid gap-x-8 gap-y-3 border-b border-border py-6 first:pt-0 md:grid-cols-[190px_minmax(0,1fr)]">
          <h3 className="flex items-center gap-3 self-start font-semibold">
            <span className={`grid size-9 place-items-center rounded-xl ${colour}`}>
              <Icon name={icon} className="size-4.5" />
            </span>
            {title}
          </h3>
          <ul className="flex min-w-0 flex-col gap-4 md:pt-1">
            {merge(summary[key] ?? []).map((grant) => (
              <li key={`${grant.where} ${grant.said} ${grant.condition}`}>
                <Line {...grant} />
              </li>
            ))}
            {!summary[key]?.length && <li className="text-muted-foreground">Nothing</li>}
          </ul>
        </section>
      ))}
      <p className="flex items-center gap-2.5 pt-5 text-muted-foreground">
        <Icon name="shield" className="size-5" />
        Everything else is denied.
      </p>
    </div>
  );
}

type Grant = { where: string; tools: string[]; said?: string; condition?: string };

/** Splits lines into their parts, and puts tools with the same words together. A line in another form is kept as it is. */
function merge(lines: string[]): Grant[] {
  const grants = new Map<string, Grant>();
  for (const line of lines) {
    const [, tools, connector, rest = ""] = /^([\w.\-]+(?:, [\w.\-]+)*|every tool) on (any connector|[a-z0-9-]+)(?:[,:] (.+))?$/s.exec(line) ?? [];
    if (!tools || !connector) {
      grants.set(line, { where: line, tools: [] });
      continue;
    }
    const key = `${connector} ${rest}`;
    const known = grants.get(key);
    if (known) known.tools.push(...tools.split(", "));
    else {
      const [said, condition] = rest.split(/(?:, )?if this holds: /);
      grants.set(key, { where: `On ${connector}`, tools: tools.split(", "), said, condition });
    }
  }
  return [...grants.values()];
}

function Line({ where, tools, said, condition }: Grant) {
  return (
    <div className="flex flex-col gap-2">
      <p className="text-[15px] break-words">
        <span className="font-medium">{where}</span>
        {said && `, ${said}`}
        {condition && ", under a condition"}
      </p>
      <p className="flex flex-wrap gap-1.5">
        {tools.map((tool) => (
          <span key={tool} className="rounded-lg bg-foreground/5 px-2 py-1 font-mono text-[12.5px] leading-tight break-all">
            {tool}
          </span>
        ))}
      </p>
      {condition && (
        <details className="text-sm">
          <summary className="cursor-pointer text-muted-foreground hover:text-foreground">Show the condition</summary>
          <p className="mt-2 rounded-xl border border-border bg-canvas px-3.5 py-2.5 font-mono text-[12.5px] leading-relaxed break-words">{condition}</p>
        </details>
      )}
    </div>
  );
}
