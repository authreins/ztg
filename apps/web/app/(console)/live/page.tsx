import type { Metadata } from "next";
import Link from "next/link";
import { Icon, type IconName } from "@/components/icon";
import { Stage } from "@/components/ui";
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
  const steps: { done: boolean; icon: IconName; href: string; title: string; text: string }[] = [
    { done: connectors.length > 0, icon: "connectors", href: "/connectors/new", title: "Add a connector", text: "Stripe’s MCP server, for example." },
    { done: connectors.some((c) => c.tools.approved), icon: "shield", href: connectors[0] ? `/connectors/${connectors[0].slug}` : "/connectors", title: "Approve its tools", text: "Agents see none until you do." },
    { done: agents.length > 0, icon: "agents", href: "/agents/new", title: "Make an agent", text: "With the starter pack stripe-safe." },
    { done: policy.active !== null, icon: "policies", href: "/policies", title: "Publish the policy", text: "Nothing is in effect before that." },
    { done: false, icon: "send", href: agents[0] ? `/agents/${agents[0].slug}?view=connect` : "/agents", title: "Connect Claude Code", text: "Make a token and run one command." },
  ];
  const next = steps.findIndex((s) => !s.done);
  return (
    <Stage side className="p-5 sm:p-9">
      <h2 className="text-[26px] leading-tight font-semibold tracking-[-0.03em] sm:text-[32px]">Five steps to the first call</h2>
      <p className="mt-1.5 max-w-[520px] text-white">Once an agent calls a tool, you see here what it asked for and what the gate said.</p>
      <ol className="mt-7 flex max-w-[620px] flex-col rounded-[22px] bg-card p-2 text-foreground shadow-ticket">
        {steps.map((s, i) => (
          <li key={s.title}>
            <Link href={s.href} aria-current={i === next ? "step" : undefined} className="group flex items-center gap-4 rounded-2xl px-3.5 py-3 hover:bg-canvas aria-[current]:bg-ring-soft">
              <span className={`grid size-10 shrink-0 place-items-center rounded-xl ${s.done ? "bg-ok-soft text-ok" : i === next ? "bg-primary text-white" : "bg-muted text-muted-foreground"}`}>
                <Icon name={s.done ? "check" : s.icon} />
              </span>
              <span className="min-w-0 flex-1">
                <span className="block font-medium">
                  {s.title}
                  {s.done && <span className="sr-only">, done</span>}
                </span>
                <span className="block text-sm text-muted-foreground">{s.text}</span>
              </span>
              <Icon name="chevron" className="size-4.5 text-faint transition-transform group-hover:translate-x-0.5" />
            </Link>
          </li>
        ))}
      </ol>
    </Stage>
  );
}
