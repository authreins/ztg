import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { Flow } from "@authreins/console/components/flow";
import { Logo } from "@authreins/console/components/logo";
import { needsSetup, sessionUser } from "@authreins/console/lib/session";
import { SignInForm } from "./form";

export const metadata: Metadata = { title: "Sign in" };

export default async function SignInPage() {
  const [user, first] = await Promise.all([sessionUser(), needsSetup()]);
  if (user) redirect("/");
  return (
    <main className="grid min-h-dvh lg:grid-cols-[minmax(440px,0.82fr)_minmax(0,1fr)]">
      <div className="flex flex-col bg-background px-6 py-7 sm:px-10 lg:px-14 lg:py-9 xl:pl-20">
        <div className="mx-auto w-full max-w-[390px]">
          <Logo />
        </div>
        <div className="mx-auto my-auto w-full max-w-[390px] py-12">
          <h1 className="text-[clamp(28px,2.5vw,34px)] leading-[1.12] font-semibold tracking-[-0.035em] text-balance">
            {first ? "Set up your gateway" : "Sign in to your gateway"}
          </h1>
          <p className="mt-2.5 text-[15px] leading-relaxed text-muted-foreground">
            {first ? "Create the admin account. It takes a minute, and you only do it once." : "See what your agents do, and approve calls when it matters."}
          </p>
          <SignInForm key={String(first)} first={first} />
        </div>
        {!first && (
          <p className="mx-auto w-full max-w-[390px] text-[13.5px] text-muted-foreground">
            Lost your password? On the server, run{" "}
            <code className="rounded-md border border-border bg-canvas px-1.5 py-0.5 font-mono text-[12.5px] whitespace-nowrap text-foreground">
              ztg-ctl reset-password
            </code>
          </p>
        )}
      </div>
      <div className="glow hidden items-center justify-center border-l border-border/70 p-10 lg:flex xl:p-14">
        <Flow className="w-full max-w-[580px]" />
      </div>
    </main>
  );
}
