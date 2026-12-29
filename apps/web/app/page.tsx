import { redirect } from "next/navigation";
import { Logo } from "@/components/logo";
import { SignOut } from "@/components/sign-out";
import { sessionUser } from "@/lib/session";

export default async function HomePage() {
  const user = await sessionUser();
  if (!user) redirect("/signin");
  return (
    <>
      <header className="border-b border-border">
        <div className="mx-auto flex max-w-[1288px] flex-wrap items-center gap-3 px-4 py-3 sm:px-6">
          <Logo />
          <span className="ml-auto text-sm break-all text-muted-foreground">
            {user.email} · {user.role}
          </span>
          <SignOut />
        </div>
      </header>
      <main className="mx-auto max-w-[1288px] px-4 py-11 sm:px-6">
        <h1 className="text-[clamp(34px,4vw,48px)] leading-[1.08] font-semibold tracking-[-0.03em]">You are signed in</h1>
        <p className="mt-2.5 max-w-[640px] text-[17px] text-muted-foreground">
          The screens for live calls, approvals, agents, policies, connectors, audit and runtimes are still being built.
        </p>
      </main>
    </>
  );
}
