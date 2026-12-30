import type { Metadata } from "next";
import Link from "next/link";
import { Icon, type IconName } from "../../components/icon";
import { load, requireUser } from "../../lib/session";
import type { Agent, AuditRow, Connectors, Policy } from "../../lib/types";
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
    <section className="overflow-clip rounded-[20px] border border-border bg-card shadow-xs">
      <div className="glow border-b border-border px-5 py-7 sm:px-7">
        <h2 className="text-[24px] leading-tight font-semibold tracking-[-0.03em]">Five steps to the first call</h2>
        <p className="mt-1.5 max-w-[560px] text-muted-foreground">Once an agent calls a tool, you see here what it asked for and what the gate said.</p>
      </div>
      <ol>
        {steps.map((s, i) => (
          <li key={s.title} className="border-b border-border last:border-0">
            <Link href={s.href} aria-current={i === next ? "step" : undefined} className="group flex items-center gap-4 px-5 py-4 transition-colors hover:bg-canvas focus-visible:-outline-offset-2 sm:px-7">
              <span className={`grid size-11 shrink-0 place-items-center rounded-[14px] ${s.done ? "bg-ok-soft text-ok" : i === next ? "bg-ring-soft text-primary" : "bg-canvas text-muted-foreground"}`}>
                <Icon name={s.done ? "check" : s.icon} />
              </span>
              <span className="min-w-0 flex-1">
                <span className="block font-medium">{s.title}</span>
                <span className="block text-[14.5px] text-muted-foreground">{s.text}</span>
              </span>
              <span className={`flex items-center gap-1.5 text-sm whitespace-nowrap ${i === next ? "font-medium text-primary" : "text-muted-foreground"}`}>
                {s.done ? "Done" : i === next ? "Start" : `Step ${i + 1}`}
                {i === next && <Icon name="arrow" className="size-4 transition-transform group-hover:translate-x-0.5" />}
              </span>
            </Link>
          </li>
        ))}
      </ol>
    </section>
  );
}
