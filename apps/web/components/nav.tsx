"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { send } from "@/lib/api";
import type { Approval, CallInDoubt } from "@/lib/types";

const screens = [
  { href: "/live", label: "Live" },
  { href: "/approvals", label: "Approvals" },
  { href: "/agents", label: "Agents" },
  { href: "/policies", label: "Policies" },
  { href: "/connectors", label: "Connectors" },
  { href: "/audit", label: "Audit" },
];

const pause = 4000;

/** The menu. It asks every few seconds whether a call waits for a person, and then loads the Approvals page again. */
export function Nav({ waiting }: { waiting: string[] }) {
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
    <nav aria-label="Console" className="order-last flex w-full gap-0.5 overflow-x-auto font-medium text-muted-foreground xl:order-none xl:w-auto xl:flex-1 xl:justify-center">
      {screens.map(({ href, label }) => (
        <Link
          key={href}
          href={href}
          aria-current={path === href ? "page" : path.startsWith(`${href}/`) ? "true" : undefined}
          className="flex shrink-0 items-center gap-1.5 rounded-full px-3 py-2 hover:bg-muted aria-[current]:bg-muted aria-[current]:text-foreground"
        >
          {label}
          {href === "/approvals" && count > 0 && (
            <span className="min-w-5 rounded-full bg-wait-soft px-1.5 py-px text-center text-xs font-semibold text-wait">
              {count}
              <span className="sr-only"> waiting</span>
            </span>
          )}
        </Link>
      ))}
    </nav>
  );
}
