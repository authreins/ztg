import Link from "next/link";
import { Icon } from "./icon";
import { Start, Stop } from "./kill-switch";
import { Logo } from "./logo";
import { Nav, type NavGroup } from "./nav";
import { Refresh } from "./refresh";
import { SignOut } from "./sign-out";
import { can, load, requireUser } from "../lib/session";
import type { Approval, CallInDoubt, KillSwitch } from "../lib/types";

export type ConsoleShellProps = {
  children: React.ReactNode;
  badge?: string;
  topBar?: React.ReactNode;
  headerSlot?: React.ReactNode;
  extraNav?: NavGroup[];
  accountSlot?: React.ReactNode;
};

/** Shared console layout with optional slots for host-specific navigation, workspace switching, and account controls. */
export async function ConsoleShell({ children, badge, topBar, headerSlot, extraNav, accountSlot }: ConsoleShellProps) {
  const user = await requireUser();
  const [{ approvals }, { calls }, { kill_switches }] = await Promise.all([
    load<{ approvals: Approval[] }>("approvals?view=pending"),
    load<{ calls: CallInDoubt[] }>("calls-in-doubt"),
    load<{ kill_switches: KillSwitch[] }>("kill-switches"),
  ]);
  const stopped = kill_switches.find((k) => k.scope === "tenant");
  return (
    <div className="min-h-dvh">
      {topBar}
      <div className={`glow ${topBar ? "min-h-[calc(100dvh-36px)]" : "min-h-dvh"} lg:grid lg:grid-cols-[240px_minmax(0,1fr)]`}>
        <header
          className={`flex items-center gap-2 border-b border-border bg-card/95 px-4 py-2.5 backdrop-blur-md lg:sticky ${
            topBar ? "lg:top-[36px] lg:h-[calc(100dvh-36px)]" : "lg:top-0 lg:h-dvh"
          } lg:flex-col lg:items-stretch lg:gap-0 lg:border-r lg:border-b-0 lg:bg-card lg:px-3.5 lg:py-5 lg:backdrop-blur-none`}
        >
        <Link href="/live" className="mr-auto rounded-lg px-1 lg:mr-0 lg:mb-5 lg:px-2.5">
          <Logo badge={badge} />
        </Link>
        {headerSlot && <div className="hidden lg:mb-5 lg:block">{headerSlot}</div>}
        <Nav waiting={[...approvals, ...calls].map((c) => c.id)} extraGroups={extraNav} />
        <div className="flex items-center gap-1 lg:mt-auto lg:flex-col lg:items-stretch lg:gap-4">
          {!stopped && can(user, "approver") && <Stop className="max-sm:min-h-10 max-sm:px-3 max-sm:text-[13px]" />}
          <div className="flex items-center gap-2.5 lg:border-t lg:border-border lg:pt-4 lg:pl-2">
            <span aria-hidden="true" className="hidden size-9 shrink-0 place-items-center rounded-full bg-ring-soft text-sm font-semibold text-primary uppercase lg:grid">
              {user.email.slice(0, 1)}
            </span>
            <span className="hidden min-w-0 flex-1 text-[13px] leading-snug lg:block">
              <span className="block truncate font-medium" title={user.email}>
                {user.email}
              </span>
              <span className="block text-muted-foreground capitalize">{user.role}</span>
            </span>
            {accountSlot ?? <SignOut />}
          </div>
        </div>
      </header>
      <div className="min-w-0 pb-24 lg:pb-12">
        {headerSlot && <div className="border-b border-border bg-card px-4 py-2.5 lg:hidden">{headerSlot}</div>}
        {stopped && (
          <div className="flex flex-wrap items-center gap-3 border-b border-destructive/25 bg-destructive-soft px-4 py-3 text-destructive sm:px-8">
            {!stopped.delivered && <Refresh />}
            <Icon name="stop" />
            <p className="min-w-0 flex-1 basis-60 font-medium">
              {stopped.delivered ? "All agents are stopped. Every new call is refused." : "Stopping all agents. Until the runtimes know, calls may still go through."}
              {stopped.reason && <span className="font-normal"> Reason: {stopped.reason}</span>}
            </p>
            {can(user, "admin") && <Start />}
          </div>
        )}
        <main className="mx-auto flex max-w-[1160px] flex-col gap-6 px-4 pt-6 sm:px-8 lg:pt-8">{children}</main>
      </div>
      </div>
    </div>
  );
}
