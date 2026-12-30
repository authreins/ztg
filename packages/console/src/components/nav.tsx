"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { Icon, type IconName } from "./icon";
import { send } from "../lib/api";
import type { Approval, CallInDoubt } from "../lib/types";

export type NavGroup = { title: string; screens: { href: string; label: string; icon: IconName }[] };

const defaultGroups: NavGroup[] = [
  {
    title: "Activity",
    screens: [
      { href: "/live", label: "Live", icon: "live" },
      { href: "/approvals", label: "Approvals", icon: "approvals" },
      { href: "/audit", label: "Audit", icon: "audit" },
    ],
  },
  {
    title: "Setup",
    screens: [
      { href: "/agents", label: "Agents", icon: "agents" },
      { href: "/policies", label: "Policies", icon: "policies" },
      { href: "/connectors", label: "Connectors", icon: "connectors" },
    ],
  },
];

const pause = 4000;

/** The menu. It asks every few seconds whether a call waits for a person, and then loads the Approvals page again. */
export function Nav({ waiting, extraGroups = [] }: { waiting: string[]; extraGroups?: NavGroup[] }) {
  const groups = extraGroups.length > 0 ? [...defaultGroups, ...extraGroups] : defaultGroups;
  const path = usePathname();
  const router = useRouter();
  const [count, setCount] = useState(waiting.length);
  const known = useRef(waiting.join());

  useEffect(() => {
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;
    async function look() {
      if (!document.hidden) {
        const [approvals, calls] = await Promise.all([send<{ approvals: Approval[] }>("GET", "approvals?view=pending"), send<{ calls: CallInDoubt[] }>("GET", "calls-in-doubt")]);
        if (stopped) return;
        if (approvals.ok && calls.ok) {
          const ids = [...approvals.data.approvals, ...calls.data.calls].map((c) => c.id);
          setCount(ids.length);
          if (ids.join() !== known.current) {
            known.current = ids.join();
            router.refresh();
          }
        } else if (!approvals.ok && approvals.error.code === "UNAUTHENTICATED") {
          router.refresh(); // which redirects to the sign-in page
          return;
        }
      }
      timer = setTimeout(look, pause);
    }
    timer = setTimeout(look, pause);
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [router]);

  return (
    // A column at the side, and on a phone a bar at the bottom.
    <nav
      aria-label="Console"
      className="fixed inset-x-0 bottom-0 z-20 flex justify-around border-t border-border bg-card/95 pb-[env(safe-area-inset-bottom)] backdrop-blur lg:static lg:flex lg:flex-col lg:justify-start lg:gap-6 lg:border-0 lg:bg-transparent lg:pb-0 lg:backdrop-blur-none"
    >
      {groups.map(({ title, screens }) => (
        <div key={title} className="contents lg:flex lg:flex-col lg:gap-0.5">
          <p className="hidden px-2.5 pb-1.5 font-mono text-[11px] font-medium tracking-[0.09em] text-faint uppercase lg:block">{title}</p>
          {screens.map(({ href, label, icon }) => (
            <Link
              key={href}
              href={href}
              aria-current={path === href ? "page" : path.startsWith(`${href}/`) ? "true" : undefined}
              className="group relative flex min-h-14 flex-col items-center justify-center gap-1 text-[11px] font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:-outline-offset-2 aria-[current]:text-primary lg:min-h-9.5 lg:flex-row lg:justify-start lg:gap-2.5 lg:rounded-xl lg:px-2.5 lg:text-[14px] lg:hover:bg-canvas lg:aria-[current]:bg-ring-soft lg:aria-[current]:font-semibold"
            >
              <Icon name={icon} className="size-5 group-aria-[current]:text-primary lg:size-4.5" />
              {label}
              {href === "/approvals" && count > 0 && (
                <span className="absolute top-1.5 left-1/2 ml-2 min-w-5 rounded-full bg-primary px-1.5 py-0.5 text-center text-[11px] leading-none font-semibold text-white tabular-nums lg:static lg:ml-auto lg:py-1 lg:text-[11.5px] lg:leading-none">
                  {count}
                  <span className="sr-only"> waiting</span>
                </span>
              )}
            </Link>
          ))}
        </div>
      ))}
    </nav>
  );
}
