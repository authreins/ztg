import Link from "next/link";
import { Start, Stop } from "@/components/kill-switch";
import { Logo, Mark } from "@/components/logo";
import { Nav } from "@/components/nav";
import { Refresh } from "@/components/refresh";
import { SignOut } from "@/components/sign-out";
import { can, load, requireUser } from "@/lib/session";
import type { Approval, CallInDoubt, KillSwitch } from "@/lib/types";

export default async function ConsoleLayout({ children }: { children: React.ReactNode }) {
  const user = await requireUser();
  const [{ approvals }, { calls }, { kill_switches }] = await Promise.all([
    load<{ approvals: Approval[] }>("approvals?view=pending"),
    load<{ calls: CallInDoubt[] }>("calls-in-doubt"),
    load<{ kill_switches: KillSwitch[] }>("kill-switches"),
  ]);
  const stopped = kill_switches.find((k) => k.scope === "tenant");
  return (
    <>
      <header className="sticky top-0 z-10 border-b border-border bg-background">
        <div className="mx-auto flex max-w-[1288px] flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3 sm:px-6">
          <Link href="/live" aria-label="AuthReins" className="mr-auto xl:mr-0">
            <Mark className="size-6 sm:hidden" />
            <span className="hidden sm:block">
              <Logo />
            </span>
          </Link>
          <Nav waiting={[...approvals, ...calls].map((c) => c.id)} />
          <span className="hidden text-right text-[13px] leading-tight break-all text-muted-foreground sm:block">
            {user.email}
            <br />
            {user.role}
          </span>
          {!stopped && can(user, "approver") && <Stop />}
          <SignOut />
        </div>
        {stopped && (
          <div className="bg-destructive-soft">
            {!stopped.delivered && <Refresh />}
            <div className="mx-auto flex max-w-[1288px] flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
              <p className="font-medium text-destructive">
                {stopped.delivered ? "All agents are stopped. Every new call is refused." : "Stopping all agents. Until the runtimes know, calls may still go through."}
                {stopped.reason && <span className="font-normal"> Reason: {stopped.reason}</span>}
              </p>
              {can(user, "admin") && <Start />}
            </div>
          </div>
        )}
      </header>
      <main className="mx-auto flex max-w-[1288px] flex-col gap-7 px-4 pt-11 pb-20 sm:px-6">{children}</main>
    </>
  );
}
