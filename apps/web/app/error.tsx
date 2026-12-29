"use client";

import { Button } from "@/components/button";
import { Logo } from "@/components/logo";

export default function ErrorPage({ retry }: { error: unknown; retry: () => void }) {
  return (
    <main className="mx-auto max-w-[640px] px-4 py-11 sm:px-6">
      <Logo />
      <h1 className="mt-11 text-[34px] leading-[1.08] font-semibold tracking-[-0.03em]">This page could not be loaded</h1>
      <p className="mt-2.5 mb-6 text-[17px] text-muted-foreground">Check that ztg-control is running and that the console can reach it, then try again.</p>
      <Button look="primary" onClick={() => retry()}>
        Try again
      </Button>
    </main>
  );
}
