import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { Flow } from "@/components/flow";
import { Logo } from "@/components/logo";
import { needsSetup, sessionUser } from "@/lib/session";
import { SignInForm } from "./form";

export const metadata: Metadata = { title: "Sign in" };

export default async function SignInPage() {
  const [user, first] = await Promise.all([sessionUser(), needsSetup()]);
  if (user) redirect("/");
  return (
    <main className="glow grid min-h-dvh lg:grid-cols-[minmax(460px,0.8fr)_minmax(0,1fr)]">
      <div className="flex flex-col px-6 py-7 sm:px-10 lg:px-14 lg:py-10 xl:pl-20">
        <div className="mx-auto w-full max-w-[400px]">
          <Logo />
        </div>
        <div className="mx-auto my-auto w-full max-w-[400px] py-12">
          <h1 className="text-[clamp(32px,2.8vw,40px)] leading-[1.1] font-semibold tracking-[-0.035em] text-balance">{first ? "Set up your gateway" : "Sign in to your gateway"}</h1>
          <p className="mt-3 text-[16.5px] leading-relaxed text-muted-foreground">
            {first ? "Make the admin account. It takes a minute, and you only do it once." : "See what your agents do, and answer when they ask."}
          </p>
          <SignInForm key={String(first)} first={first} />
        </div>
        {!first && (
          <p className="mx-auto w-full max-w-[400px] text-sm text-muted-foreground">
            Lost your password? On the server, run <code className="rounded-md border border-border bg-card px-1.5 py-0.5 font-mono text-[13px] whitespace-nowrap text-foreground">ztg-ctl reset-password</code>
          </p>
        )}
      </div>
      <div className="relative hidden lg:block">
        <Flow className="absolute inset-0 m-auto h-[min(94%,960px)] w-[94%]" />
      </div>
    </main>
  );
}
