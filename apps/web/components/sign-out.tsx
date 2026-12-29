"use client";

import { Icon } from "@/components/icon";
import { useSend } from "@/lib/use-send";

export function SignOut() {
  const { run, busy, error } = useSend(); // the page then sees that the session is gone and redirects
  return (
    <>
      <button type="button" aria-label="Sign out" title="Sign out" disabled={busy} onClick={() => run("POST", "auth/logout")} className="grid size-10 shrink-0 place-items-center rounded-xl text-muted-foreground hover:bg-foreground/6 hover:text-foreground disabled:opacity-45">
        <Icon name="out" />
      </button>
      {error && (
        <p role="alert" className="fixed inset-x-4 bottom-20 z-30 mx-auto max-w-[480px] rounded-2xl bg-destructive-soft px-4 py-3 shadow-card lg:bottom-6">
          You are still signed in. {error.message}
        </p>
      )}
    </>
  );
}
