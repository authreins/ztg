import Link from "next/link";
import { Icon } from "@/components/icon";
import { Start, Stop } from "@/components/kill-switch";
import { Logo } from "@/components/logo";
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
    <div className="min-h-dvh bg-canvas lg:grid lg:grid-cols-[244px_minmax(0,1fr)]">
      <header className="flex items-center gap-2 px-4 py-2.5 lg:sticky lg:top-0 lg:h-dvh lg:flex-col lg:items-stretch lg:gap-0 lg:px-3.5 lg:py-5">
        <Link href="/live" className="mr-auto rounded-lg px-1 lg:mr-0 lg:mb-7 lg:px-2.5">
          <Logo />
        </Link>
        <Nav waiting={[...approvals, ...calls].map((c) => c.id)} />
        <div className="flex items-center gap-1 lg:mt-auto lg:flex-col lg:items-stretch lg:gap-4">
          {!stopped && can(user, "approver") && <Stop className="max-sm:min-h-10 max-sm:px-3 max-sm:text-[13px]" />}
          <div className="flex items-center gap-2.5 lg:border-t lg:border-foreground/8 lg:pt-4 lg:pl-2">
            <span aria-hidden="true" className="hidden size-9 shrink-0 place-items-center rounded-full bg-deep text-sm font-semibold text-white uppercase lg:grid">
              {user.email.slice(0, 1)}
            </span>
            <span className="hidden min-w-0 flex-1 text-[13px] leading-snug lg:block">
              <span className="block truncate font-medium" title={user.email}>
                {user.email}
              </span>
              <span className="block text-muted-foreground capitalize">{user.role}</span>
            </span>
            <SignOut />
          </div>
        </div>
      </header>
      <div className="min-h-[calc(100dvh-62px)] min-w-0 rounded-t-[24px] bg-card pb-24 shadow-sheet lg:my-2 lg:mr-2 lg:min-h-[calc(100dvh-16px)] lg:rounded-[24px] lg:pb-10">
        {stopped && (
          <div className="flex flex-wrap items-center gap-3 rounded-t-[24px] bg-destructive px-5 py-3 text-white sm:px-8">
            {!stopped.delivered && <Refresh />}
            <Icon name="stop" />
            <p className="min-w-0 flex-1 basis-60 font-medium">
              {stopped.delivered ? "All agents are stopped. Every new call is refused." : "Stopping all agents. Until the runtimes know, calls may still go through."}
              {stopped.reason && <span className="font-normal"> Reason: {stopped.reason}</span>}
            </p>
            {can(user, "admin") && <Start />}
          </div>
        )}
        <main className="mx-auto flex max-w-[1180px] flex-col gap-6 px-4 pt-7 sm:px-8 lg:pt-9">{children}</main>
      </div>
    </div>
  );
}
