import type { Tone } from "@/lib/calls";
import type { Summary } from "@/lib/types";

export const parts: { key: "allowed" | "needs_approval" | "blocked" | "limits"; title: string; tone: Tone; colour: string }[] = [
  { key: "allowed", title: "Allowed", tone: "ok", colour: "text-ok" },
  { key: "needs_approval", title: "Asks a person", tone: "wait", colour: "text-wait" },
  { key: "blocked", title: "Denied", tone: "no", colour: "text-destructive" },
  { key: "limits", title: "Limits", tone: "plain", colour: "" },
];

/** What an agent may do, in the words that ztg-control makes from the compiled rules. */
export function Surface({ summary }: { summary: Summary }) {
  return (
    <div className="grid gap-x-8 gap-y-6 md:grid-cols-2">
      {parts.map(({ key, title, colour }) => (
        <div key={key} className="min-w-0">
          <h3 className={`font-semibold ${colour}`}>{title}</h3>
          <ul className="mt-1.5 flex flex-col gap-2 text-sm">
            {summary[key]?.map((line) => (
              <li key={line} className="break-words">
                {line}
              </li>
            ))}
            {!summary[key]?.length && <li className="text-muted-foreground">Nothing</li>}
          </ul>
        </div>
      ))}
      <p className="text-sm text-muted-foreground md:col-span-2">Everything else is denied.</p>
    </div>
  );
}
