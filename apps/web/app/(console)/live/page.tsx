import type { Metadata } from "next";
import Link from "next/link";
import { Card } from "@/components/ui";
import { load, requireUser } from "@/lib/session";
import type { Agent, AuditRow, Connectors, Policy } from "@/lib/types";
import { Live } from "./live";

export const metadata: Metadata = { title: "Live" };

export default async function LivePage() {
  await requireUser();
  const { events } = await load<{ events: AuditRow[] }>("audit?limit=100");
  return <Live first={events}>{events.length === 0 && <Start />}</Live>;
}

/** What is left to do before the first call. */
async function Start() {
  const [{ connectors }, { agents }, policy] = await Promise.all([load<Connectors>("connectors"), load<{ agents: Agent[] }>("agents"), load<Policy>("policy")]);
  const steps = [
    { done: connectors.length > 0, href: "/connectors/new", title: "Add a connector", text: "Stripe’s MCP server, for example." },
    { done: connectors.some((c) => c.tools.approved), href: "/connectors", title: "Approve its tools", text: "Agents see none until you do." },
    { done: agents.length > 0, href: "/agents/new", title: "Make an agent", text: "With the starter pack stripe-safe." },
    { done: policy.active !== null, href: "/policies", title: "Publish the policy", text: "Nothing is in effect before that." },
    { done: false, href: agents[0] ? `/agents/${agents[0].slug}` : "/agents", title: "Connect Claude Code", text: "Make a token and run one command." },
  ];
  const next = steps.findIndex((s) => !s.done);
  return (
    <Card title="Five steps to the first call">
      <ol className="flex flex-col">
        {steps.map((s, i) => (
          <li key={s.title} className="flex items-center gap-4 border-t border-border py-3.5 first:border-0">
            <span className={`grid size-8 shrink-0 place-items-center rounded-full text-sm font-semibold ${s.done ? "bg-ok-soft text-ok" : i === next ? "bg-primary text-primary-foreground" : "bg-muted text-muted-foreground"}`}>{s.done ? <span aria-label="Done">✓</span> : i + 1}</span>
            <span>
              {s.done ? (
                <span className="font-medium">{s.title}</span>
              ) : (
                <Link href={s.href} className="font-medium underline decoration-border underline-offset-3 hover:decoration-foreground">
                  {s.title}
                </Link>
              )}
              <span className="block text-sm text-muted-foreground">{s.text}</span>
            </span>
          </li>
        ))}
      </ol>
    </Card>
  );
}
