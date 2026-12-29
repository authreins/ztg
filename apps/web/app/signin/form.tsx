"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState, type SubmitEvent } from "react";
import { Button } from "@/components/button";
import { post, type ApiError } from "@/lib/api";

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
    const failed = await post(first ? "auth/setup" : "auth/login", fields);
    if (!failed) {
      router.refresh(); // this page then sees the session and redirects
      return;
    }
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
          <Field name="code" label="Setup code" hint="ztg-control prints it in its log when it starts. It stops working once there is an admin." invalid={invalid} autoComplete="off" autoCapitalize="characters" spellCheck={false} className="font-mono" />
        )}
        <Field name="email" label="Email" invalid={invalid} type="email" autoComplete="username" />
        <Field name="password" label="Password" hint={first ? "At least 12 characters." : undefined} invalid={invalid} type="password" autoComplete={first ? "new-password" : "current-password"} />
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

function Field({ name, label, hint, invalid, className = "", ...props }: { name: string; label: string; hint?: string; invalid?: string } & React.ComponentProps<"input">) {
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={name} className="text-sm font-medium">
        {label}
      </label>
      <input
        id={name}
        name={name}
        required
        aria-invalid={invalid === name}
        aria-describedby={hint ? `${name}-hint` : undefined}
        className={`min-h-11.5 w-full rounded-[11px] border border-border bg-background px-3 text-base aria-invalid:border-destructive ${className}`}
        {...props}
      />
      {hint && (
        <p id={`${name}-hint`} className="text-[13px] text-muted-foreground">
          {hint}
        </p>
      )}
    </div>
  );
}

function Countdown({ seconds }: { seconds: number }) {
  const two = (n: number) => String(n).padStart(2, "0");
  return (
    // Hidden from screen readers, which would otherwise read it out every second.
    <span aria-hidden="true" className="font-mono tabular-nums">
      {two(Math.floor(seconds / 60))}:{two(seconds % 60)}
    </span>
  );
}
