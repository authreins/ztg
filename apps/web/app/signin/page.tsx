import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { Flow, Gate } from "@/components/flow";
import { Logo, Mark } from "@/components/logo";
import { needsSetup, sessionUser } from "@/lib/session";
import { SignInForm } from "./form";

export const metadata: Metadata = { title: "Sign in" };

export default async function SignInPage() {
  const [user, first] = await Promise.all([sessionUser(), needsSetup()]);
  if (user) redirect("/");
  return (
    <main className="grid min-h-dvh grid-rows-[190px_1fr] bg-card lg:grid-cols-[minmax(480px,0.82fr)_minmax(0,1fr)] lg:grid-rows-1">
      <div className="relative z-10 order-last -mt-7 flex flex-col rounded-t-[28px] bg-card px-6 pt-8 pb-8 sm:px-10 lg:order-none lg:mt-0 lg:rounded-none lg:px-14 lg:py-10 xl:px-20">
        <div className="mx-auto w-full max-w-[420px]">
          <Logo />
        </div>
        <div className="mx-auto my-auto w-full max-w-[420px] py-10">
          <h1 className="text-[clamp(34px,3.2vw,46px)] leading-[1.06] font-semibold tracking-[-0.035em] text-balance">{first ? "Set up your gateway" : "Sign in to your gateway"}</h1>
          <p className="mt-3.5 text-[17px] leading-relaxed text-muted-foreground">
            {first ? "Make the admin account. It takes a minute, and you only do it once." : "See what your agents do, and answer when they ask."}
          </p>
          <SignInForm key={String(first)} first={first} />
        </div>
        {!first && (
          <p className="mx-auto w-full max-w-[420px] text-sm text-muted-foreground">
            Lost your password? On the server, run <code className="rounded-md bg-muted px-1.5 py-0.5 font-mono text-[13px] whitespace-nowrap text-foreground">ztg-ctl reset-password</code>
          </p>
        )}
      </div>
      <div className="stage relative overflow-clip lg:m-3 lg:rounded-[28px]">
        <Gate />
        <span className="absolute top-1/2 left-1/2 grid size-17 -translate-x-1/2 -translate-y-[calc(50%+14px)] place-items-center rounded-[22px] bg-deep text-white ring-6 ring-white/20 lg:hidden">
          <Mark className="size-8" />
        </span>
        <Flow className="absolute inset-x-0 top-1/2 mx-auto hidden h-[min(88%,900px)] max-w-[92%] -translate-y-1/2 lg:block" />
      </div>
    </main>
  );
}
