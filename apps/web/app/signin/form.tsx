"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState, type SubmitEvent } from "react";
import { Button } from "@authreins/console/components/button";
import { Field } from "@authreins/console/components/field";
import { Icon, type IconName } from "@authreins/console/components/icon";
import { Countdown } from "@authreins/console/components/time";
import { send, type ApiError } from "@authreins/console/lib/api";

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
  const [visible, setVisible] = useState(false);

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
      <form method="post" onSubmit={submit} className="mt-8 flex flex-col gap-5">
        <div role="alert" className="empty:hidden">
          {locked ? (
            <Said icon="clock" tone="bg-wait-soft">
              Too many tries. You can try again in <Countdown seconds={wait} />
              <span className="sr-only">{Math.ceil((error?.retry_after_seconds ?? 0) / 60)} minutes</span>.
            </Said>
          ) : (
            error &&
            error.code !== "TOO_MANY_TRIES" && (
              <Said icon="alert" tone="bg-destructive-soft">
                {error.message}
                {error.code === "ALREADY_SET_UP" && (
                  <button type="button" onClick={() => router.refresh()} className="ml-1 font-medium underline underline-offset-3">
                    Go to sign-in
                  </button>
                )}
              </Said>
            )
          )}
        </div>
        {first && (
          <Field name="code" aria-invalid={invalid === "code"} label="Setup code" hint="ztg-control prints it in its log when it starts, after setup_code=" placeholder="ABCD-EFGH-JKLM" autoFocus autoComplete="off" autoCapitalize="characters" spellCheck={false} className={`${tall} font-mono tracking-[0.08em] uppercase placeholder:normal-case`} />
        )}
        <Field name="email" aria-invalid={invalid === "email"} label="Email" type="email" autoFocus={!first} autoComplete="username" placeholder="you@company.com" className={tall} />
        <div className="relative">
          <Field name="password" aria-invalid={invalid === "password"} label="Password" hint={first ? "At least 12 characters." : undefined} type={visible ? "text" : "password"} autoComplete={first ? "new-password" : "current-password"} className={`${tall} pr-13`} />
          <button type="button" aria-label="Show the password" aria-pressed={visible} onClick={() => setVisible(!visible)} className="absolute top-7 right-1 grid size-11 place-items-center rounded-lg text-faint hover:text-foreground">
            <Icon name={visible ? "hidden" : "eye"} />
          </button>
        </div>
        <Button type="submit" look="primary" disabled={busy || locked} className="mt-1 min-h-13 w-full gap-2 text-base">
          {busy ? "One moment…" : first ? "Create the admin account" : "Sign in"}
          {!busy && <Icon name="arrow" className="size-4.5" />}
        </Button>
      </form>
    </>
  );
}

const tall = "min-h-13 px-4";

function Said({ icon, tone, children }: { icon: IconName; tone: string; children: React.ReactNode }) {
  return (
    <div className={`flex gap-3 rounded-xl px-4 py-3 ${tone}`}>
      <Icon name={icon} className="mt-0.5 size-5" />
      <p>{children}</p>
    </div>
  );
}
