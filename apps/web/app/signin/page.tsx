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
    <main className="mx-auto grid min-h-dvh max-w-[1288px] items-center gap-9 px-4 py-11 sm:px-6 lg:grid-cols-[1fr_1.2fr] lg:gap-16">
      <div>
        <Logo />
        <h1 className="mt-11 text-[clamp(40px,4.8vw,60px)] leading-[1.08] font-bold tracking-[-0.035em]">
          {first ? "Set up" : "Sign in"}
          <br />
          <span className="text-faint">{first ? "your gateway" : "to your gateway"}</span>
        </h1>
        <SignInForm key={String(first)} first={first} />
      </div>
      <Flow />
    </main>
  );
}
