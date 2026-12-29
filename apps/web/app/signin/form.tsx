"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState, type SubmitEvent } from "react";
import { Button } from "@/components/button";
import { Field } from "@/components/field";
import { Countdown } from "@/components/time";
import { send, type ApiError } from "@/lib/api";

// Which field an error is about. Errors about the whole form are not listed.
const fieldOf: Record<string, string> = {
  WRONG_SETUP_CODE: "code",
  INVALID_EMAIL: "email",
  PASSWORD_TOO_SHORT: "password",
  PASSWORD_TOO_LONG: "password",
};

export function SignInForm({ first }: { first: boolean }) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [wait, setWait] = useState(0);

  const locked = wait > 0;
  useEffect(() => {
    if (!locked) return;
    const timer = setInterval(() => setWait((s) => s - 1), 1000);
    return () => clearInterval(timer);
  }, [locked]);

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = Object.fromEntries([...new FormData(form)].map(([name, value]) => [name, String(value)]));
    setBusy(true);
    setError(null);
    const result = await send("POST", first ? "auth/setup" : "auth/login", fields);
    if (result.ok) {
      router.refresh(); // this page then sees the session and redirects
      return;
    }
    const failed = result.error;
    setBusy(false);
    setError(failed);
    setWait(failed.retry_after_seconds ?? 0);
    form.querySelector<HTMLInputElement>(`[name=${fieldOf[failed.code] ?? "password"}]`)?.focus();
  }

  const invalid = error ? fieldOf[error.code] : undefined;
  return (
    <>
      {/* post, so that a form sent before the script has loaded keeps the password out of the address. */}
      <form method="post" onSubmit={submit} className="mt-7 flex max-w-[440px] flex-col gap-4.5 rounded-[22px] border border-border bg-card p-6 shadow-card">
        <div role="alert" className="empty:hidden">
          {locked ? (
            <p className="rounded-[14px] bg-wait-soft px-4 py-3">
              Too many tries. You can try again in <Countdown seconds={wait} />
              <span className="sr-only">{Math.ceil((error?.retry_after_seconds ?? 0) / 60)} minutes</span>.
            </p>
          ) : (
            error &&
            error.code !== "TOO_MANY_TRIES" && (
              <p className="rounded-[14px] bg-destructive-soft px-4 py-3">
                {error.message}
                {error.code === "ALREADY_SET_UP" && (
                  <button type="button" onClick={() => router.refresh()} className="ml-1 font-medium underline underline-offset-3">
                    Go to sign-in
                  </button>
                )}
              </p>
            )
          )}
        </div>
        {first && (
          <Field name="code" aria-invalid={invalid === "code"} label="Setup code" hint="ztg-control prints it in its log when it starts. It stops working once there is an admin." autoComplete="off" autoCapitalize="characters" spellCheck={false} className="font-mono" />
        )}
        <Field name="email" aria-invalid={invalid === "email"} label="Email" type="email" autoComplete="username" />
        <Field name="password" aria-invalid={invalid === "password"} label="Password" hint={first ? "At least 12 characters." : undefined} type="password" autoComplete={first ? "new-password" : "current-password"} />
        <Button type="submit" look="primary" disabled={busy || locked}>
          {first ? "Create the admin account" : "Sign in"}
        </Button>
      </form>
      {!first && (
        <p className="mt-4.5 text-[13.5px] text-muted-foreground">
          Lost your password? On the server, run <code className="font-mono">ztg-ctl reset-password</code>.
        </p>
      )}
    </>
  );
}
