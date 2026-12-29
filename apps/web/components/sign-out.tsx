"use client";

import { Button } from "@/components/button";
import { useSend } from "@/lib/use-send";

export function SignOut() {
  const { run, busy, error } = useSend(); // the page then sees that the session is gone and redirects
  return (
    <>
      <Button className="min-h-10 rounded-full" disabled={busy} onClick={() => run("POST", "auth/logout")}>
        Sign out
      </Button>
      {error && (
        <p role="alert" className="w-full rounded-[14px] bg-destructive-soft px-4 py-3">
          You are still signed in. {error.message}
        </p>
      )}
    </>
  );
}
